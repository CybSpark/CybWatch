"""CybWatch: a local-only, read-only TLS certificate monitor."""
from __future__ import annotations

import argparse
import csv
import hmac
import io
import json
import logging
import math
import os
import re
import secrets
import socket
import ssl
import threading
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes

WEB = Path(__file__).parent / "web"
TIMEOUT = 8
MAX_TARGETS = 100
TOKEN = secrets.token_urlsafe(32)
LOG = logging.getLogger("cybwatch")


def utcnow():
    return datetime.now(timezone.utc)


def normalize(host, port=443):
    if not isinstance(host, str) or not host.strip():
        raise ValueError("Enter a hostname or IP address.")
    host = host.strip().rstrip(".")
    # Require explicit host names rather than opaque URLs or path inputs.
    try:
        import ipaddress
        host = str(ipaddress.ip_address(host))
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("Invalid hostname.") from exc
        if len(host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        ):
            raise ValueError("Invalid hostname. Use a domain name without a path.")
    if isinstance(port, bool) or not isinstance(port, (str, int)):
        raise ValueError("Invalid port.")
    try:
        port = int(port)
    except ValueError as exc:
        raise ValueError("Invalid port.") from exc
    if not 1 <= port <= 65535:
        raise ValueError("Port must be from 1 to 65535.")
    return host, port


def classify(not_before, not_after, now, trusted, warn_days):
    days = math.ceil((not_after - now).total_seconds() / 86400)
    if now >= not_after:
        return "expired", days
    if now < not_before:
        return "not_yet_valid", days
    if not trusted:
        return "untrusted", days
    if days <= warn_days:
        return "warning", days
    return "healthy", days


def handshake(host, port, context, timeout):
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as sock:
            return sock.getpeercert(binary_form=True), sock.version()


def probe(host, port, warn_days, timeout=TIMEOUT, now=None):
    """Try normal TLS verification first. Retrieve metadata only on verification error.

    The unverified connection never sends HTTP, application credentials or payloads.
    It cannot be classified healthy, even when its expiry is far in the future.
    """
    now = now or utcnow()
    base = {"checked_at": now.isoformat(), "trusted": False}
    try:
        try:
            der, protocol = handshake(host, port, ssl.create_default_context(), timeout)
            trusted, trust_error = True, None
        except ssl.SSLCertVerificationError as exc:
            trusted, trust_error = False, str(exc.verify_message)
            inspect = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            inspect.check_hostname = False
            inspect.verify_mode = ssl.CERT_NONE
            der, protocol = handshake(host, port, inspect, timeout)
        cert = x509.load_der_x509_certificate(der)
        start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
        status, days = classify(start, end, now, trusted, warn_days)
        return dict(base, status=status, days=days, not_before=start.isoformat(),
                    expires_at=end.isoformat(), issuer=cert.issuer.rfc4514_string(),
                    subject=cert.subject.rfc4514_string(), fingerprint=cert.fingerprint(hashes.SHA256()).hex(),
                    protocol=protocol, trusted=trusted, error=trust_error)
    except (OSError, ssl.SSLError, ValueError) as exc:
        return dict(base, status="unreachable", error=str(exc)[:300])


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.RLock()
        self.items = {}
        if self.path.exists():
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            self.items = {t["id"]: t for t in saved["targets"]}

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"targets": list(self.items.values())}, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        if os.name == "posix":
            os.chmod(self.path, 0o600)

    def list(self):
        with self.lock:
            return json.loads(json.dumps(list(self.items.values())))

    def add(self, data):
        if not isinstance(data, dict):
            raise ValueError("Expected an object.")
        host, port = normalize(data.get("host"), data.get("port", 443))
        label = data.get("label", "")
        days = data.get("warn_days", 30)
        if not isinstance(label, str) or len(label) > 80:
            raise ValueError("Label must be 80 characters or less.")
        if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 365:
            raise ValueError("Warning threshold must be 1–365 days.")
        key = secrets.token_hex(8)
        with self.lock:
            if any(t["host"] == host and t["port"] == port for t in self.items.values()):
                raise ValueError("Target already exists.")
            if len(self.items) >= MAX_TARGETS:
                raise ValueError(f"Limit of {MAX_TARGETS} targets reached.")
            target = dict(id=key, host=host, port=port, label=label.strip(),
                          warn_days=days, result=None)
            self.items[key] = target
            self.save()
            return dict(target)

    def remove(self, key):
        with self.lock:
            if key not in self.items:
                return False
            del self.items[key]
            self.save()
            return True

    def update_result(self, key, result):
        with self.lock:
            item = self.items.get(key)
            if not item:
                return
            previous = (item.get("result") or {}).get("status")
            item["result"] = result
            self.save()
            if previous != result["status"]:
                LOG.info("%s:%s status %s -> %s", item["host"], item["port"], previous, result["status"])


class Monitor:
    def __init__(self, store, interval, probe_fn=probe):
        self.store = store
        self.interval = interval
        self.probe_fn = probe_fn
        self.pool = ThreadPoolExecutor(max_workers=5)
        self.lock = threading.Lock()
        self.pending = set()
        self.stop_event = threading.Event()

    def queue(self, key=None):
        with self.lock:
            for t in self.store.list():
                k = t["id"]
                if (key is None or k == key) and k not in self.pending:
                    self.pending.add(k)
                    self.pool.submit(self.run, t)

    def run(self, t):
        try:
            result = self.probe_fn(t["host"], t["port"], t["warn_days"])
            self.store.update_result(t["id"], result)
        except Exception:
            LOG.exception("Probe failed")
        finally:
            with self.lock:
                self.pending.discard(t["id"])

    def scheduler(self):
        self.queue()
        while not self.stop_event.wait(self.interval):
            self.queue()

    def close(self):
        self.stop_event.set()
        self.pool.shutdown(wait=True, cancel_futures=True)


def report_csv(targets):
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(["label", "host", "port", "status", "days", "expiry_utc", "trusted", "issuer", "checked_at", "error"])
    def safe(value):
        # Spreadsheet formula injection protection.
        if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r", "\n")):
            return "'" + value
        return value
    for target in targets:
        r = target.get("result") or {}
        writer.writerow([safe(value) for value in (target["label"], target["host"], target["port"],
            r.get("status", "pending"), r.get("days"), r.get("expires_at"), r.get("trusted"),
            r.get("issuer"), r.get("checked_at"), r.get("error"))])
    return buf.getvalue()


def demo_data(store):
    """Populate only reserved .test hosts; no actual certificate is represented."""
    rows = [("api.example.test", "Example API", 92, "healthy"),
            ("portal.example.test", "Example portal", 14, "warning"),
            ("vpn.example.test", "Example VPN", -3, "expired"),
            ("internal.example.test", "Example local CA", 118, "untrusted")]
    now = utcnow()
    for host, label, days, status in rows:
        t = store.add({"host": host, "label": label})
        store.update_result(t["id"], dict(status=status, days=days, checked_at=now.isoformat(),
            expires_at=(now + timedelta(days=days)).isoformat(), trusted=status in {"healthy","warning"},
            issuer="CN=Synthetic Example CA", error="Simulated untrusted chain" if status=="untrusted" else None))


def demo_probe(host, port, warn_days):
    """No network access; all checks in demo mode are synthetic."""
    cases = {"api.example.test": 92, "portal.example.test": 14, "vpn.example.test": -3, "internal.example.test": 118}
    days = cases.get(host, 60)
    now = utcnow(); end=now+timedelta(days=days)
    trusted = host not in {"internal.example.test","vpn.example.test"}
    status, days = classify(now-timedelta(days=365), end, now, trusted, warn_days)
    return dict(status=status, days=days, trusted=trusted, checked_at=now.isoformat(),
                expires_at=end.isoformat(), issuer="CN=Synthetic Example CA",
                error="Simulated untrusted chain" if status=="untrusted" else None)


class App(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(20)
    server_version = "CybWatch"
    sys_version = ""

    def local_host(self):
        # DNS-rebinding defense for the single-user, loopback-only admin panel.
        try:
            p = urlsplit("//" + self.headers.get("Host", ""))
            return p.hostname in {"localhost", "127.0.0.1", "::1"} and not p.username and not p.password
        except ValueError:
            return False

    def authorized(self):
        return self.local_host() and hmac.compare_digest(self.headers.get("X-CybWatch-Token", ""), TOKEN)

    def send_data(self, code, body, mime, extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def json(self, code, data):
        self.send_data(code, json.dumps(data, ensure_ascii=False), "application/json; charset=utf-8")

    def do_GET(self):
        if not self.local_host():
            return self.json(403, {"error": "Use localhost."})
        path = urlsplit(self.path).path
        if path == "/":
            return self.send_data(200, (WEB / "index.html").read_text(encoding="utf-8").replace("__TOKEN__", TOKEN), "text/html; charset=utf-8")
        if path in {"/style.css", "/app.js"}:
            mime = "text/css" if path.endswith(".css") else "application/javascript"
            return self.send_data(200, (WEB / path[1:]).read_bytes(), mime)
        if path == "/api/targets":
            return self.json(200, {"targets": self.server.store.list(), "interval": self.server.monitor.interval, "demo": getattr(self.server, "demo", False)})
        if path == "/api/export":
            return self.send_data(200, "\ufeff" + report_csv(self.server.store.list()), "text/csv; charset=utf-8",
                                  {"Content-Disposition": 'attachment; filename="cybwatch-DEMO.csv"' if getattr(self.server, "demo", False) else 'attachment; filename="cybwatch.csv"'})
        return self.json(404, {"error": "Not found."})

    def do_POST(self):
        if not self.authorized():
            return self.json(403, {"error": "Invalid session or host."})
        try:
            path = urlsplit(self.path).path
            if path == "/api/targets":
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 4096:
                    raise ValueError("Invalid request size.")
                data = json.loads(self.rfile.read(length))
                if getattr(self.server, "demo", False):
                    if not isinstance(data, dict):
                        raise ValueError("Expected an object.")
                    host, _ = normalize(data.get("host"), data.get("port",443))
                    if not host.endswith(".test"):
                        raise ValueError("Demo mode accepts only synthetic .test hostnames.")
                target = self.server.store.add(data)
                self.server.monitor.queue(target["id"])
                return self.json(201, target)
            if path == "/api/check":
                self.server.monitor.queue()
                return self.json(202, {"ok": True})
            match = re.fullmatch(r"/api/check/([0-9a-f]{16})", path)
            if match:
                key = match.group(1)
                if not any(t["id"] == key for t in self.server.store.list()):
                    return self.json(404, {"error": "Target not found."})
                self.server.monitor.queue(key)
                return self.json(202, {"ok": True})
            return self.json(404, {"error": "Not found."})
        except (ValueError, UnicodeError) as exc:
            return self.json(400, {"error": str(exc)})

    def do_DELETE(self):
        if not self.authorized():
            return self.json(403, {"error": "Invalid session or host."})
        match = re.fullmatch(r"/api/targets/([0-9a-f]{16})", urlsplit(self.path).path)
        if match and self.server.store.remove(match.group(1)):
            return self.json(200, {"ok": True})
        return self.json(404, {"error": "Target not found."})

    def log_message(self, fmt, *args):
        LOG.debug(fmt, *args)


def main(argv=None, *, open_browser=False):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1", choices=["127.0.0.1", "0.0.0.0"],
                        help="Use 0.0.0.0 only inside an isolated container with a loopback port mapping.")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--interval", type=int, default=900, help="Check interval in seconds (minimum 60).")
    parser.add_argument("--data", default="data/targets.json")
    parser.add_argument("--demo", action="store_true", help="Isolated simulated demo, no TLS connections or persistent changes.")
    args = parser.parse_args(argv)
    if args.interval < 60:
        parser.error("--interval must be at least 60")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    demo_dir = tempfile.TemporaryDirectory() if args.demo else None
    store = Store(Path(demo_dir.name)/"demo.json" if demo_dir else args.data)
    if args.demo:
        demo_data(store)
    monitor = Monitor(store, args.interval, demo_probe if args.demo else probe)
    server = ThreadingHTTPServer((args.bind, args.port), App)
    server.store, server.monitor, server.demo = store, monitor, args.demo
    thread = threading.Thread(target=monitor.scheduler, daemon=True)
    thread.start()
    LOG.info("Dashboard: http://127.0.0.1:%d", server.server_port)
    if open_browser:
        import webbrowser
        threading.Thread(target=webbrowser.open, args=(f"http://127.0.0.1:{server.server_port}",), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        monitor.close()
        if demo_dir:
            demo_dir.cleanup()


if __name__ == "__main__":
    main()
