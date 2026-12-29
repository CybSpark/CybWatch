"""CybWatch: a local-only, read-only TLS certificate monitor."""
from __future__ import annotations

import argparse
import csv
import hmac
import io
import ipaddress
import json
import logging
import math
import os
import re
import queue
import stat
import sys
import secrets
import socket
import ssl
import threading
import tempfile
import time
import unicodedata
from collections import deque
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer as _ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from native_policy import NativePolicy, delta_us, FIRST, STATUS, CERTIFICATE, ALERT, REMEMBER, ascii_endpoint_candidate

WEB = Path(__file__).parent / "web"
TIMEOUT = 8
MAX_TARGETS = 100
MAX_EVENTS = 500
VERSION = "0.3.3"
CONFIG_FORMAT = "cybwatch-targets"
CONFIG_VERSION = 1
MAX_IMPORT_BYTES = 128 * 1024
CONFIG_FIELDS = ("host", "port", "label", "warn_days", "paused")
PROBE_WORKERS = 5
MAX_HTTP_WORKERS = 16
HTTP_DEADLINE = 20
MAX_STORE_BYTES = 4 * 1024 * 1024
MAX_CERT_FIELD = 2048
STATUSES = {"healthy", "warning", "expired", "not_yet_valid", "untrusted", "unreachable"}
TOKEN = secrets.token_urlsafe(32)
LOG = logging.getLogger("cybwatch")
# Explicit opt-in before worker threads start; default Python reference.
RUST_POLICY = None


def utcnow():
    return datetime.now(timezone.utc)


def bounded_text(value, limit):
    return value[:limit] if isinstance(value, str) else ""


def has_control(value):
    return any(unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in value)


def normalize_reference(host, port=443):
    if not isinstance(host, str) or not host.strip() or len(host) > 253 or has_control(host):
        raise ValueError("Enter a valid hostname or IP address (no control characters).")
    host = host.strip()
    if host.endswith("."):
        host = host[:-1]
    try:
        # A link-local scope identifies the local interface, not the TLS name.
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address) and ip.scope_id:
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,32}", ip.scope_id):
                raise ValueError("Invalid IPv6 interface scope.")
        host = str(ip)
    except ValueError:
        if "%" in host or ":" in host:
            raise ValueError("Invalid IP address or interface scope.")
        # Python's built-in codec uses older IDNA name preparation. Keep
        # unambiguous Unicode names (including Cyrillic), but never silently
        # resolve a different name caused by lossy IDNA2003 mappings.
        try:
            candidate = unicodedata.normalize("NFC", host).lower()
            ascii_host = candidate.encode("idna").decode("ascii").lower()
            if not candidate.isascii() and ascii_host.encode("ascii").decode("idna").lower() != candidate:
                raise ValueError("Ambiguous Unicode hostname; enter its exact ASCII punycode instead.")
            host = ascii_host
        except UnicodeError as exc:
            raise ValueError("Invalid or ambiguous hostname; use exact ASCII punycode.") from exc
        labels = host.split(".")
        if len(host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels
        ):
            raise ValueError("Invalid hostname. Use a domain name without a path.")
        # Some system resolvers interpret shortened, octal or hex numeric
        # forms as IPv4 addresses. Do not feed ambiguous forms to the resolver.
        if all(re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", label) for label in labels):
            raise ValueError("Use a canonical IPv4 address.")
    if isinstance(port, bool) or not isinstance(port, (str, int)):
        raise ValueError("Invalid port.")
    try:
        port = int(port)
    except ValueError as exc:
        raise ValueError("Invalid port.") from exc
    if not 1 <= port <= 65535:
        raise ValueError("Port must be from 1 to 65535.")
    return host, port


def normalize(host, port=443):
    native = RUST_POLICY
    if native is None or not ascii_endpoint_candidate(host, port):
        return normalize_reference(host, port)
    # A rejected reference remains rejected with exactly its original message.
    # A native acceptance disagreement disables preview, never admits an endpoint.
    try:
        reference = normalize_reference(host, port)
    except ValueError:
        native.guarded(None, lambda: native.normalize_ascii(host, port))
        raise
    return native.guarded(reference, lambda: native.normalize_ascii(host, port))


def classify_reference(not_before, not_after, now, trusted, warn_days):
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


def classify(not_before, not_after, now, trusted, warn_days):
    reference = classify_reference(not_before, not_after, now, trusted, warn_days)
    native = RUST_POLICY
    if native is None or type(trusted) is not bool or type(warn_days) is not int or not 1 <= warn_days <= 365:
        return reference
    return native.guarded(reference, lambda: native.classify(
        delta_us(not_before - now), delta_us(not_after - now), trusted, warn_days))


def event_plan_reference(previous, current, previous_cert, cert):
    flags = FIRST if previous is None else STATUS if previous != current else 0
    if flags and current != "healthy":
        flags |= ALERT
    if cert:
        flags |= REMEMBER
        if previous_cert and cert["fingerprint"] != previous_cert["fingerprint"]:
            flags |= CERTIFICATE
    return flags


def event_plan(previous, current, previous_cert, cert):
    reference = event_plan_reference(previous, current, previous_cert, cert)
    native = RUST_POLICY
    if native is None:
        return reference
    return native.guarded(reference, lambda: native.events(
        previous, current, bool(previous_cert), bool(cert),
        bool(previous_cert and cert and previous_cert["fingerprint"] == cert["fingerprint"])))


def remaining(deadline, cancelled=None):
    if cancelled is not None and cancelled():
        raise TimeoutError("TLS check cancelled.")
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("TLS check deadline exceeded.")
    return seconds


class BoundedResolver:
    """Bound OS DNS calls; a hung system resolver cannot hold up shutdown."""
    def __init__(self):
        self.jobs = queue.Queue(maxsize=PROBE_WORKERS)
        self.lock = threading.Lock()
        self.started = False

    def _ensure_workers(self):
        with self.lock:
            if not self.started:
                for _ in range(PROBE_WORKERS):
                    threading.Thread(target=self._worker, daemon=True, name="cybwatch-dns").start()
                self.started = True

    def _worker(self):
        while True:
            host, port, deadline, cancelled, done, result = self.jobs.get()
            try:
                remaining(deadline, cancelled)
                result.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM,
                                                 proto=socket.IPPROTO_TCP))
            except Exception as exc:
                result.append(exc)
            finally:
                done.set()
                self.jobs.task_done()

    def resolve(self, host, port, deadline, cancelled=None):
        remaining(deadline, cancelled)
        self._ensure_workers()
        done, result = threading.Event(), []
        try:
            self.jobs.put_nowait((host, port, deadline, cancelled, done, result))
        except queue.Full as exc:
            raise TimeoutError("DNS resolver queue is busy.") from exc
        # No worker per request; the event wait is interruptible between small
        # slices to abandon a result promptly when its target is removed.
        while not done.is_set():
            done.wait(min(0.1, remaining(deadline, cancelled)))
        remaining(deadline, cancelled)
        if isinstance(result[0], Exception):
            raise result[0]
        return result[0]


RESOLVER = BoundedResolver()


def handshake(host, port, context, timeout, cancelled=None):
    deadline = time.monotonic() + timeout
    addresses = RESOLVER.resolve(host, port, deadline, cancelled)
    last_error = None
    for family, socktype, proto, _, addr in addresses:
        remaining(deadline, cancelled)
        try:
            raw = socket.socket(family, socktype, proto)
            try:
                raw.settimeout(remaining(deadline, cancelled))
                raw.connect(addr)
            except BaseException:
                raw.close()
                raise
        except OSError as exc:
            last_error = exc
            continue
        # The zone identifier belongs to the local interface only.
        tls_name = host.split("%", 1)[0] if ":" in host else host
        with raw:
            raw.settimeout(remaining(deadline, cancelled))
            with context.wrap_socket(raw, server_hostname=tls_name) as sock:
                return sock.getpeercert(binary_form=True), sock.version()
    raise last_error or OSError("No address available.")


def probe(host, port, warn_days, timeout=TIMEOUT, now=None, cancelled=None):
    """Verify TLS first; fallback only observes metadata on another connection."""
    deadline = time.monotonic() + timeout
    verification_error = None
    def connect(context):
        budget = remaining(deadline, cancelled)
        if cancelled is None:
            return handshake(host, port, context, budget)
        return handshake(host, port, context, budget, cancelled=cancelled)
    base = {"checked_at": (now or utcnow()).isoformat(), "trusted": False}
    try:
        try:
            context = ssl.create_default_context()
            der, protocol = connect(context)
            trusted, trust_error = True, None
        except ssl.SSLCertVerificationError as exc:
            trusted = False
            verification_error = bounded_text(str(exc.verify_message), 300)
            inspect = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            inspect.check_hostname = False
            inspect.verify_mode = ssl.CERT_NONE
            der, protocol = connect(inspect)
            trust_error = ("Verification failed on the first connection: " + verification_error
                           + ". Metadata observed on a separate unverified connection.")
        cert = x509.load_der_x509_certificate(der)
        start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
        checked = now or utcnow()
        status, days = classify(start, end, checked, trusted, warn_days)
        return dict(base, checked_at=checked.isoformat(), status=status, days=days,
                    not_before=start.isoformat(), expires_at=end.isoformat(),
                    issuer=bounded_text(cert.issuer.rfc4514_string(), MAX_CERT_FIELD),
                    subject=bounded_text(cert.subject.rfc4514_string(), MAX_CERT_FIELD),
                    fingerprint=cert.fingerprint(hashes.SHA256()).hex(),
                    protocol=protocol, trusted=trusted, error=trust_error)
    except (OSError, ssl.SSLError, ValueError) as exc:
        message = bounded_text(str(exc), 300)
        if verification_error is not None:
            message = "TLS verification failed: " + verification_error + ". Separate metadata check failed: " + message
        return dict(base, status="unreachable", error=message)


def timestamp(value):
    if not isinstance(value, str) or len(value) > 64:
        return False
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is not None
    except ValueError:
        return False


def validate_result(result):
    if result is None:
        return
    if (not isinstance(result, dict) or not isinstance(result.get("status"), str)
            or result["status"] not in STATUSES):
        raise ValueError("Invalid stored certificate result.")
    for key in ("checked_at", "not_before", "expires_at"):
        if result.get(key) is not None and not timestamp(result[key]):
            raise ValueError("Invalid stored certificate timestamp.")
    if result.get("days") is not None and (type(result["days"]) is not int or abs(result["days"]) > 4000000):
        raise ValueError("Invalid stored expiry days.")
    if result.get("trusted") is not None and type(result["trusted"]) is not bool:
        raise ValueError("Invalid stored trust flag.")
    if result.get("fingerprint") is not None and (not isinstance(result["fingerprint"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", result["fingerprint"])):
        raise ValueError("Invalid stored certificate fingerprint.")
    for key in ("issuer", "subject", "protocol", "error"):
        if result.get(key) is not None and (not isinstance(result[key], str) or len(result[key]) > MAX_CERT_FIELD):
            raise ValueError("Invalid stored certificate text.")


def validate_certificate(cert):
    if cert is None:
        return
    if (not isinstance(cert, dict) or not isinstance(cert.get("fingerprint"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", cert["fingerprint"])
            or not timestamp(cert.get("expires_at"))
            or (cert.get("trusted") is not None and type(cert["trusted"]) is not bool)):
        raise ValueError("Invalid stored previous certificate.")


def parse_json(raw):
    """Reject duplicate object keys, non-finite constants and invalid UTF-8."""
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON field.")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError("Invalid JSON constant.")

    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object,
                          parse_constant=reject_constant)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("Invalid UTF-8 JSON document.") from exc


def target_config(data, *, strict=False):
    """Return only the validated configuration fields; never accept runtime state."""
    if not isinstance(data, dict):
        raise ValueError("Expected a target object.")
    if strict and set(data) != set(CONFIG_FIELDS):
        raise ValueError("Target entries must contain only host, port, label, warn_days and paused.")
    if strict and type(data.get("port")) is not int:
        raise ValueError("Target port must be an integer.")
    host, port = normalize(data.get("host"), data.get("port", 443))
    label, days, paused = data.get("label", ""), data.get("warn_days", 30), data.get("paused", False)
    if not isinstance(label, str) or len(label) > 80 or has_control(label):
        raise ValueError("Label must be 80 characters or less, without control characters.")
    if type(days) is not int or not 1 <= days <= 365:
        raise ValueError("Warning threshold must be 1–365 days.")
    if type(paused) is not bool:
        raise ValueError("Paused must be true or false.")
    return dict(host=host, port=port, label=label.strip(), warn_days=days, paused=paused)


def validate_config(document, *, demo=False):
    if (not isinstance(document, dict) or set(document) != {"format", "schema_version", "demo", "targets"}
            or document["format"] != CONFIG_FORMAT or type(document["schema_version"]) is not int
            or document["schema_version"] != CONFIG_VERSION or type(document["demo"]) is not bool):
        raise ValueError("Invalid CybWatch targets configuration format.")
    if document["demo"] != demo:
        raise ValueError("Demo configurations can only be imported in demo mode, and real configurations only in the monitor.")
    if not isinstance(document["targets"], list) or len(document["targets"]) > MAX_TARGETS:
        raise ValueError(f"Configuration may contain at most {MAX_TARGETS} target entries.")
    validated, seen = [], set()
    for data in document["targets"]:
        target = target_config(data, strict=True)
        if demo and not target["host"].endswith(".test"):
            raise ValueError("Demo mode accepts only synthetic .test hostnames.")
        endpoint = (target["host"], target["port"])
        if endpoint in seen:
            raise ValueError("Duplicate endpoint in the import file; no targets imported.")
        seen.add(endpoint)
        validated.append(target)
    return validated


def validate_target(target):
    if not isinstance(target, dict) or not isinstance(target.get("id"), str) or not re.fullmatch(r"[0-9a-f]{16}", target["id"]):
        raise ValueError("Invalid stored target ID.")
    host, port = normalize(target.get("host"), target.get("port"))
    if host != target["host"] or port != target["port"]:
        raise ValueError("Stored target uses an ambiguous or non-canonical address.")
    label = target.get("label")
    if not isinstance(label, str) or len(label) > 80 or has_control(label):
        raise ValueError("Invalid stored label.")
    if type(target.get("warn_days")) is not int or not 1 <= target["warn_days"] <= 365:
        raise ValueError("Invalid stored warning threshold.")
    if type(target.get("paused", False)) is not bool:
        raise ValueError("Invalid stored pause state.")
    if (type(target.get("awaiting_refresh", False)) is not bool
            or target.get("paused", False) and target.get("awaiting_refresh", False)):
        raise ValueError("Invalid stored refresh state.")
    validate_result(target.get("result"))
    validate_certificate(target.get("last_certificate"))


def validate_event(event, targets):
    if (not isinstance(event, dict) or not isinstance(event.get("target_id"), str)
            or event["target_id"] not in targets):
        raise ValueError("Invalid stored event target.")
    target = targets[event["target_id"]]
    if (event.get("host"), event.get("port"), event.get("label")) != (target["host"], target["port"], target["label"]):
        raise ValueError("Invalid stored event endpoint.")
    if (not isinstance(event.get("id"), str) or not re.fullmatch(r"[a-f0-9]{32}", event["id"])
            or event.get("kind") not in ("first_check", "status_changed", "certificate_changed")
            or not timestamp(event.get("checked_at")) or type(event.get("alert")) is not bool
            or event.get("previous_status") not in tuple(STATUSES) + (None,)):
        raise ValueError("Invalid stored history event.")
    validate_result(event)
    if event["kind"] == "certificate_changed":
        if not isinstance(event.get("fingerprint"), str):
            raise ValueError("Missing new certificate fingerprint.")
        validate_certificate({"fingerprint": event.get("previous_fingerprint"),
                              "expires_at": event.get("previous_expires_at"),
                              "trusted": event.get("previous_trusted")})
        if not timestamp(event.get("expires_at")):
            raise ValueError("Missing new certificate expiry.")


class Store:
    def __init__(self, path):
        self.path = Path(path).absolute()
        self.lock = threading.RLock()
        self.items = {}
        # Process-local observation generations are not persisted or exported.
        self.revisions = {}
        self.revision_counter = 0
        self.events = []
        self.ensure_directory()
        if self.path.is_symlink() or self.path.exists():
            saved = self.read_saved()
            if not isinstance(saved, dict) or not isinstance(saved.get("targets"), list) or len(saved["targets"]) > MAX_TARGETS:
                raise ValueError("Invalid stored target list; original file left intact.")
            events = saved.get("events", [])
            if not isinstance(events, list) or len(events) > MAX_EVENTS:
                raise ValueError("Invalid stored history; original file left intact.")
            endpoints = set()
            for item in saved["targets"]:
                validate_target(item)
                if item["id"] in self.items or (item["host"], item["port"]) in endpoints:
                    raise ValueError("Duplicate stored target.")
                endpoints.add((item["host"], item["port"]))
                item.setdefault("paused", False)
                item.setdefault("awaiting_refresh", False)
                self.items[item["id"]] = item
                self.revisions[item["id"]] = self._next_revision()
                if "last_certificate" not in item:
                    item["last_certificate"] = self.certificate(item.get("result") or {})
            ids = set()
            for event in events:
                validate_event(event, self.items)
                if event["id"] in ids:
                    raise ValueError("Duplicate stored history ID.")
                ids.add(event["id"])
            self.events = events

    def ensure_directory(self):
        parent = self.path.parent
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if parent.is_symlink() or not parent.is_dir():
            raise ValueError("Storage directory must be a real private directory.")
        if os.name == "posix":
            info = parent.stat()
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError("Storage directory must be owned by this user and not writable by others.")

    def read_saved(self):
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        if self.path.is_symlink():
            raise ValueError("Refusing symbolic-link data file.")
        fd = os.open(self.path, flags)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_STORE_BYTES:
                raise ValueError("Storage file must be a regular, bounded JSON file.")
            if os.name == "posix":
                if info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o022:
                    raise ValueError("Storage file ownership or permissions are unsafe.")
                os.fchmod(f.fileno(), 0o600)
            raw = f.read(MAX_STORE_BYTES + 1)
        if len(raw) > MAX_STORE_BYTES:
            raise ValueError("Storage file exceeds size limit.")
        try:
            return parse_json(raw)
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise ValueError("Storage file is invalid JSON; original file left intact.") from exc

    def save(self):
        self.ensure_directory()
        if self.path.is_symlink():
            raise ValueError("Refusing symbolic-link data file.")
        data = json.dumps({"targets": list(self.items.values()), "events": self.events},
                          ensure_ascii=False, allow_nan=False, indent=2).encode("utf-8")
        if len(data) > MAX_STORE_BYTES:
            raise ValueError("Storage size limit reached.")
        # mkstemp uses an unpredictable exclusive file, 0600 on POSIX.
        fd, tmp = tempfile.mkstemp(prefix=".cybwatch-", suffix=".tmp", dir=self.path.parent)
        try:
            with os.fdopen(fd, "wb") as f:
                if os.name == "posix":
                    os.fchmod(f.fileno(), 0o600)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def contains(self, key):
        with self.lock:
            return key in self.items

    def list(self):
        with self.lock:
            return json.loads(json.dumps(list(self.items.values())))

    def snapshot(self):
        with self.lock:
            return json.loads(json.dumps({"targets": list(self.items.values()), "events": self.events}))

    @staticmethod
    def certificate(result):
        # A failed check is not a new certificate; use only actual fingerprint
        # and expiry metadata. Trust is recorded separately from identity.
        fingerprint = result.get("fingerprint")
        if (result.get("status") != "unreachable" and isinstance(fingerprint, str)
                and re.fullmatch(r"[a-f0-9]{64}", fingerprint) and result.get("expires_at")):
            return {k: result.get(k) for k in ("fingerprint", "expires_at", "trusted")}
        return None

    def event(self, item, result, kind, previous_status, previous_cert=None, cert=None, *, alert):
        record = dict(id=secrets.token_hex(16), target_id=item["id"], host=item["host"],
                      port=item["port"], label=item["label"], kind=kind,
                      checked_at=result.get("checked_at") or utcnow().isoformat(),
                      status=result["status"], previous_status=previous_status,
                      alert=alert,
                      trusted=result.get("trusted"), days=result.get("days"),
                      expires_at=result.get("expires_at"))
        if cert:
            record["fingerprint"] = cert["fingerprint"]
        if previous_cert and kind == "certificate_changed":
            record["previous_fingerprint"] = previous_cert["fingerprint"]
            record["previous_expires_at"] = previous_cert["expires_at"]
            record["previous_trusted"] = previous_cert["trusted"]
        self.events.append(record)
        self.events = self.events[-MAX_EVENTS:]
        LOG.info("%r:%s %s: %s -> %s", item["host"], item["port"], kind,
                 previous_status, result["status"])

    def _next_revision(self):
        # Even a theoretically reused target ID must not inherit an older job.
        self.revision_counter += 1
        return self.revision_counter

    def _new_target(self, validated):
        key = secrets.token_hex(8)
        while key in self.items:
            key = secrets.token_hex(8)
        item = dict(id=key, **validated, awaiting_refresh=False, result=None, last_certificate=None)
        self.items[key] = item
        self.revisions[key] = self._next_revision()
        return item

    def add(self, data):
        validated = target_config(data)
        with self.lock:
            if any(t["host"] == validated["host"] and t["port"] == validated["port"]
                   for t in self.items.values()):
                raise ValueError("Target already exists.")
            if len(self.items) >= MAX_TARGETS:
                raise ValueError(f"Limit of {MAX_TARGETS} targets reached.")
            target = self._new_target(validated)
            try:
                self.save()
            except Exception:
                del self.items[target["id"]]
                del self.revisions[target["id"]]
                raise
            return dict(target)

    def export_config(self, *, demo=False):
        with self.lock:
            return dict(format=CONFIG_FORMAT, schema_version=CONFIG_VERSION, demo=demo,
                        targets=[{key: item[key] for key in CONFIG_FIELDS}
                                 for item in self.items.values()])

    def import_config(self, document, *, demo=False):
        # Validate all entries before the first state change; under the same
        # storage lock check duplicates/capacity and save a single transaction.
        validated = validate_config(document, demo=demo)
        with self.lock:
            existing = {(t["host"], t["port"]) for t in self.items.values()}
            additions = [t for t in validated if (t["host"], t["port"]) not in existing]
            if len(self.items) + len(additions) > MAX_TARGETS:
                raise ValueError(f"Import would exceed the limit of {MAX_TARGETS} targets; no targets imported.")
            ids = []
            try:
                for target in additions:
                    ids.append(self._new_target(target)["id"])
                if ids:
                    self.save()
            except Exception:
                for key in ids:
                    del self.items[key]
                    del self.revisions[key]
                raise
            return {"ids": ids, "skipped": len(validated) - len(additions)}

    def set_paused(self, key, paused):
        if type(paused) is not bool:
            raise ValueError("Paused must be true or false.")
        with self.lock:
            item = self.items.get(key)
            if not item:
                return False
            if item["paused"] == paused:
                return True
            old_revision, old_paused = self.revisions[key], item["paused"]
            old_refresh = item["awaiting_refresh"]
            item["paused"] = paused
            # A resumed target retains its historical observation, but it no
            # longer represents current health until this generation commits.
            item["awaiting_refresh"] = not paused
            self.revisions[key] = self._next_revision()
            try:
                self.save()
            except Exception:
                item["paused"] = old_paused
                item["awaiting_refresh"] = old_refresh
                self.revisions[key] = old_revision
                raise
            return True

    def probe_targets(self):
        # Only send immutable probe inputs to the bounded worker queue.
        with self.lock:
            return [dict(id=key, host=t["host"], port=t["port"], warn_days=t["warn_days"],
                         revision=self.revisions[key])
                    for key, t in self.items.items() if not t["paused"]]

    def probe_current(self, key, revision=None):
        with self.lock:
            item = self.items.get(key)
            return bool(item and not item["paused"] and
                        (revision is None or self.revisions[key] == revision))

    def remove(self, key):
        with self.lock:
            if key not in self.items:
                return False
            previous_events = self.events
            previous_item = self.items.pop(key)
            previous_revision = self.revisions.pop(key)
            self.events = [event for event in self.events if event["target_id"] != key]
            try:
                self.save()
            except Exception:
                self.items[key] = previous_item
                self.revisions[key] = previous_revision
                self.events = previous_events
                raise
            return True

    def update_result(self, key, result, revision=None):
        with self.lock:
            item = self.items.get(key)
            if (not item or item["paused"]
                    or (revision is not None and self.revisions[key] != revision)
                    or (item["awaiting_refresh"] and revision is None)):
                return
            validate_result(result)
            previous_item = dict(item)
            previous_events = list(self.events)
            previous = (item.get("result") or {}).get("status")
            previous_cert = item.get("last_certificate")
            cert = self.certificate(result)
            flags = event_plan(previous, result["status"], previous_cert, cert)
            if flags & (FIRST | STATUS):
                self.event(item, result, "first_check" if flags & FIRST else "status_changed",
                           previous, cert=cert, alert=bool(flags & ALERT))
            if flags & CERTIFICATE:
                self.event(item, result, "certificate_changed", previous,
                           previous_cert=previous_cert, cert=cert, alert=False)
            item["result"] = result
            item["awaiting_refresh"] = False
            if flags & REMEMBER:
                item["last_certificate"] = cert
            try:
                self.save()
            except Exception:
                self.items[key] = previous_item
                self.events = previous_events
                raise


class Monitor:
    def __init__(self, store, interval, probe_fn=probe):
        self.store = store
        self.interval = interval
        self.probe_fn = probe_fn
        self.condition = threading.Condition()
        self.pending = set()
        self.jobs = deque()
        self.stop_event = threading.Event()
        self.workers = [threading.Thread(target=self.worker, daemon=True, name="cybwatch-probe")
                        for _ in range(PROBE_WORKERS)]
        for worker in self.workers:
            worker.start()

    @staticmethod
    def job_key(target):
        return target["id"], target["revision"]

    def queue(self, key=None, *, keys=None):
        selected = set(keys) if keys is not None else ({key} if key is not None else None)
        with self.condition:
            if self.stop_event.is_set():
                return
            targets = self.store.probe_targets()
            live = {self.job_key(t) for t in targets}
            # A paused, deleted or superseded revision is never a waiting job
            # after refresh, and is rechecked just before the actual probe.
            removed = {self.job_key(t) for t in self.jobs if self.job_key(t) not in live}
            self.jobs = deque(t for t in self.jobs if self.job_key(t) in live)
            self.pending.difference_update(removed)
            for target in targets:
                ident = self.job_key(target)
                if (selected is None or target["id"] in selected) and ident not in self.pending:
                    if len(self.jobs) >= MAX_TARGETS:
                        break
                    self.pending.add(ident)
                    self.jobs.append(target)
            self.condition.notify_all()

    def cancel(self, key):
        with self.condition:
            # Do not cancel a newer resume which raced after an earlier pause.
            removed = {self.job_key(t) for t in self.jobs
                       if t["id"] == key and not self.store.probe_current(*self.job_key(t))}
            self.jobs = deque(t for t in self.jobs if self.job_key(t) not in removed)
            self.pending.difference_update(removed)

    def worker(self):
        while True:
            with self.condition:
                self.condition.wait_for(lambda: self.stop_event.is_set() or self.jobs)
                if self.stop_event.is_set():
                    return
                target = self.jobs.popleft()
            self.run(target)

    def run(self, t):
        try:
            ident = self.job_key(t)
            if self.stop_event.is_set() or not self.store.probe_current(*ident):
                return
            if self.probe_fn is probe:
                result = probe(t["host"], t["port"], t["warn_days"],
                               cancelled=lambda: self.stop_event.is_set() or not self.store.probe_current(*ident))
            else:
                result = self.probe_fn(t["host"], t["port"], t["warn_days"])
            if not self.stop_event.is_set():
                self.store.update_result(t["id"], result, revision=t["revision"])
        except Exception:
            LOG.exception("Probe failed")
        finally:
            with self.condition:
                self.pending.discard(self.job_key(t))

    def scheduler(self):
        self.queue()
        while not self.stop_event.wait(self.interval):
            self.queue()

    def close(self):
        self.stop_event.set()
        with self.condition:
            self.pending.difference_update(self.job_key(t) for t in self.jobs)
            self.jobs.clear()
            self.condition.notify_all()
        # Running probes have a shared deadline. Daemon workers also ensure a
        # blocked operating-system DNS or file operation cannot hang process exit.
        deadline = time.monotonic() + TIMEOUT + 1
        for worker in self.workers:
            worker.join(max(0, deadline - time.monotonic()))


def csv_safe(value):
    if isinstance(value, str):
        stripped = value.lstrip()
        if (stripped and has_control(stripped[0])) or (value and has_control(value[0])) or stripped.startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠")):
            return "'" + value
    return value


def events_csv(events):
    fields = ["checked_at", "label", "host", "port", "kind", "alert", "previous_status",
              "status", "days", "trusted", "expires_at", "fingerprint", "previous_fingerprint",
              "previous_expires_at", "previous_trusted"]
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(fields)
    for event in events:
        writer.writerow([csv_safe(event.get(field)) for field in fields])
    return buf.getvalue()


def report_csv(targets):
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(["label", "host", "port", "status", "days", "expiry_utc", "trusted", "issuer", "checked_at", "error", "last_status"])
    for target in targets:
        r = target.get("result") or {}
        writer.writerow([csv_safe(value) for value in (target["label"], target["host"], target["port"],
            "paused" if target.get("paused", False) else
            "pending" if target.get("awaiting_refresh", False) else r.get("status", "pending"),
            r.get("days"), r.get("expires_at"), r.get("trusted"),
            r.get("issuer"), r.get("checked_at"), r.get("error"), r.get("status", "pending"))])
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
        # Fictional historical transitions make the demo useful without access
        # to a real endpoint or any user's persistent data.
        if status in {"warning", "expired"}:
            previous_days = (31 if status == "warning" else 7)
            store.update_result(t["id"], dict(status="healthy" if status == "warning" else "warning",
                days=previous_days, checked_at=(now-timedelta(days=previous_days-days)).isoformat(),
                expires_at=(now+timedelta(days=days)).isoformat(), trusted=True,
                fingerprint=demo_fingerprint(host)))
        elif host == "api.example.test":
            store.update_result(t["id"], dict(status="warning", days=3,
                checked_at=(now-timedelta(days=1)).isoformat(),
                expires_at=(now+timedelta(days=2)).isoformat(), trusted=True,
                fingerprint="0"*64))
        store.update_result(t["id"], demo_probe(host, 443, 30))
    store.events.sort(key=lambda e: e["checked_at"])
    store.save()


def demo_fingerprint(host):
    import hashlib
    return hashlib.sha256(("synthetic:" + host).encode()).hexdigest()


def demo_probe(host, port, warn_days):
    """No network access; all checks in demo mode are synthetic."""
    cases = {"api.example.test": 92, "portal.example.test": 14, "vpn.example.test": -3, "internal.example.test": 118}
    days = cases.get(host, 60)
    now = utcnow(); end=now+timedelta(days=days)
    trusted = host not in {"internal.example.test","vpn.example.test"}
    status, days = classify(now-timedelta(days=365), end, now, trusted, warn_days)
    return dict(status=status, days=days, trusted=trusted, checked_at=now.isoformat(),
                expires_at=end.isoformat(), issuer="CN=Synthetic Example CA", fingerprint=demo_fingerprint(host),
                error="Simulated untrusted chain" if status=="untrusted" else None)


class ThreadingHTTPServer(_ThreadingHTTPServer):
    """Bound pre-auth connections and their absolute lifetime."""
    daemon_threads = True
    block_on_close = False
    request_queue_size = MAX_HTTP_WORKERS

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(MAX_HTTP_WORKERS)
        self.container_mode = False
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError)):
            LOG.debug("Local HTTP connection closed before response.")
            return
        super().handle_error(request, client_address)

    def process_request_thread(self, request, client_address):
        def expire():
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        timer = threading.Timer(HTTP_DEADLINE, expire)
        timer.daemon = True
        timer.start()
        try:
            super().process_request_thread(request, client_address)
        finally:
            timer.cancel()
            self.slots.release()


class App(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(HTTP_DEADLINE)
    server_version = "CybWatch"
    sys_version = ""

    def local_host(self):
        try:
            if not getattr(self.server, "container_mode", False) and not ipaddress.ip_address(self.client_address[0]).is_loopback:
                return False
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1:
                return False
            host = hosts[0]
            if has_control(host) or not re.fullmatch(r"(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?", host, re.IGNORECASE):
                return False
            parsed = urlsplit("//" + host)
            return parsed.port is None or 1 <= parsed.port <= 65535
        except ValueError:
            return False

    def authorized(self):
        if not self.local_host():
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin.lower() != "http://" + self.headers["Host"].lower():
            return False
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None and site not in {"same-origin", "none"}:
            return False
        tokens = self.headers.get_all("X-CybWatch-Token") or []
        return (len(tokens) == 1 and re.fullmatch(r"[A-Za-z0-9_-]{43}", tokens[0]) is not None
                and hmac.compare_digest(tokens[0], TOKEN))

    def route(self):
        if not self.path.startswith("/") or self.path.startswith("//") or has_control(self.path):
            raise ValueError("Invalid request path.")
        return self.path.split("?", 1)[0]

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

    def read_json(self, limit, *, require_mime=False):
        lengths = self.headers.get_all("Content-Length") or []
        if (len(lengths) != 1 or self.headers.get("Transfer-Encoding") is not None
                or not re.fullmatch(r"[0-9]{1,6}", lengths[0])):
            raise ValueError("Invalid request framing.")
        length = int(lengths[0])
        if not 1 <= length <= limit:
            raise ValueError("Invalid request size.")
        if require_mime and self.headers.get_content_type() != "application/json":
            raise ValueError("Import expects an application/json file.")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("Incomplete request body.")
        return parse_json(raw)

    def do_GET(self):
        if not self.local_host():
            return self.json(403, {"error": "Use localhost."})
        try:
            path = self.route()
        except ValueError:
            return self.json(400, {"error": "Invalid request path."})
        if path == "/":
            return self.send_data(200, (WEB / "index.html").read_text(encoding="utf-8"), "text/html; charset=utf-8")
        if path in {"/style.css", "/app.js"}:
            mime = "text/css" if path.endswith(".css") else "application/javascript"
            return self.send_data(200, (WEB / path[1:]).read_bytes(), mime)
        if path.startswith("/api/") and not self.authorized():
            return self.json(403, {"error": "Valid local session required."})
        if path == "/api/targets":
            return self.json(200, {**self.server.store.snapshot(), "version": VERSION,
                                   "interval": self.server.monitor.interval, "demo": getattr(self.server, "demo", False)})
        if path == "/api/targets/export":
            demo = getattr(self.server, "demo", False)
            document = self.server.store.export_config(demo=demo)
            body = json.dumps(document, ensure_ascii=False, allow_nan=False, indent=2)
            filename = "cybwatch-targets-DEMO.json" if demo else "cybwatch-targets.json"
            return self.send_data(200, body, "application/json; charset=utf-8",
                                  {"Content-Disposition": f'attachment; filename="{filename}"'})
        if path == "/api/history/export":
            return self.send_data(200, "\ufeff" + events_csv(self.server.store.snapshot()["events"]),
                                  "text/csv; charset=utf-8",
                                  {"Content-Disposition": 'attachment; filename="cybwatch-history-DEMO.csv"' if getattr(self.server, "demo", False) else 'attachment; filename="cybwatch-history.csv"'})
        if path == "/api/export":
            return self.send_data(200, "\ufeff" + report_csv(self.server.store.list()), "text/csv; charset=utf-8",
                                  {"Content-Disposition": 'attachment; filename="cybwatch-DEMO.csv"' if getattr(self.server, "demo", False) else 'attachment; filename="cybwatch.csv"'})
        return self.json(404, {"error": "Not found."})

    def do_POST(self):
        if not self.authorized():
            return self.json(403, {"error": "Invalid session or host."})
        try:
            path = self.route()
            if path == "/api/targets":
                data = self.read_json(4096)
                if getattr(self.server, "demo", False):
                    if not isinstance(data, dict):
                        raise ValueError("Expected an object.")
                    host, _ = normalize(data.get("host"), data.get("port",443))
                    if not host.endswith(".test"):
                        raise ValueError("Demo mode accepts only synthetic .test hostnames.")
                target = self.server.store.add(data)
                if not target["paused"]:
                    self.server.monitor.queue(target["id"])
                return self.json(201, target)
            if path == "/api/targets/import":
                document = self.read_json(MAX_IMPORT_BYTES, require_mime=True)
                result = self.server.store.import_config(document, demo=getattr(self.server, "demo", False))
                if result["ids"]:
                    self.server.monitor.queue(keys=result["ids"])
                return self.json(201, {"added": len(result["ids"]), "skipped": result["skipped"]})
            match = re.fullmatch(r"/api/targets/([0-9a-f]{16})/(pause|resume)", path)
            if match:
                key, operation = match.groups()
                paused = operation == "pause"
                if not self.server.store.set_paused(key, paused):
                    return self.json(404, {"error": "Target not found."})
                self.server.monitor.cancel(key)
                if not paused:
                    self.server.monitor.queue(key)
                return self.json(200, {"ok": True, "paused": paused})
            if path == "/api/check":
                self.server.monitor.queue()
                return self.json(202, {"ok": True})
            match = re.fullmatch(r"/api/check/([0-9a-f]{16})", path)
            if match:
                key = match.group(1)
                if not self.server.store.contains(key):
                    return self.json(404, {"error": "Target not found."})
                if not self.server.store.probe_current(key):
                    return self.json(409, {"error": "Target is paused. Resume it before checking."})
                self.server.monitor.queue(key)
                return self.json(202, {"ok": True})
            return self.json(404, {"error": "Not found."})
        except (ValueError, UnicodeError, RecursionError) as exc:
            return self.json(400, {"error": bounded_text(str(exc), 300)})
        except OSError:
            return self.json(503, {"error": "Could not save local storage."})

    def do_DELETE(self):
        if not self.authorized():
            return self.json(403, {"error": "Invalid session or host."})
        try:
            path = self.route()
        except ValueError:
            return self.json(400, {"error": "Invalid request path."})
        match = re.fullmatch(r"/api/targets/([0-9a-f]{16})", path)
        try:
            if match and self.server.store.remove(match.group(1)):
                self.server.monitor.cancel(match.group(1))
                return self.json(200, {"ok": True})
        except (OSError, ValueError):
            return self.json(503, {"error": "Could not save local storage."})
        return self.json(404, {"error": "Target not found."})

    def log_message(self, fmt, *args):
        LOG.debug(fmt, *args)


def main(argv=None, *, open_browser=False):
    global RUST_POLICY
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1", choices=["127.0.0.1", "0.0.0.0"],
                        help="Use 0.0.0.0 only with --container-mode and a host loopback port mapping.")
    parser.add_argument("--container-mode", action="store_true",
                        help="Explicit Docker networking mode; keep published port on host loopback.")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--interval", type=int, default=900, help="Check interval in seconds (minimum 60).")
    parser.add_argument("--data", default="data/targets.json")
    parser.add_argument("--demo", action="store_true", help="Isolated simulated demo, no TLS connections or persistent changes.")
    parser.add_argument("--rust-core", action="store_true",
                        help="Opt in to the Rust validity/history policy preview with Python parity guard.")
    args = parser.parse_args(argv)
    if args.interval < 60:
        parser.error("--interval must be at least 60")
    if (args.bind == "0.0.0.0") != args.container_mode:
        parser.error("Non-loopback bind requires explicit --container-mode; do not expose the dashboard.")
    if not 0 <= args.port <= 65535:
        parser.error("Port must be 0–65535.")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    RUST_POLICY = None
    if args.rust_core:
        try:
            RUST_POLICY = NativePolicy()
        except (OSError, ValueError, AttributeError) as exc:
            parser.error(f"Cannot enable Rust policy preview: {exc}")
        print("Rust policy preview enabled (Python parity guard active).", flush=True)
    demo_dir = tempfile.TemporaryDirectory() if args.demo else None
    try:
        store = Store(Path(demo_dir.name)/"demo.json" if demo_dir else args.data)
    except (ValueError, OSError) as exc:
        if demo_dir:
            demo_dir.cleanup()
        parser.error(f"Cannot open local storage: {exc}")
    if args.demo:
        demo_data(store)
    monitor = Monitor(store, args.interval, demo_probe if args.demo else probe)
    server = ThreadingHTTPServer((args.bind, args.port), App)
    server.store, server.monitor, server.demo = store, monitor, args.demo
    server.container_mode = args.container_mode
    thread = threading.Thread(target=monitor.scheduler, daemon=True)
    thread.start()
    # Fragment is never sent as an HTTP URL. The browser sends the session
    # key only in authenticated same-origin API request headers.
    session_url = f"http://127.0.0.1:{server.server_port}/#session={TOKEN}"
    print("Private local dashboard link (do not share): " + session_url, flush=True)
    if open_browser:
        import webbrowser
        threading.Thread(target=webbrowser.open, args=(session_url,), daemon=True).start()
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
