"""Exercise the actual frozen Windows executable, not the Python source."""
import io
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import threading
from urllib.error import HTTPError
from urllib.request import urlopen, Request
import zipfile


exe = Path(sys.argv[1]).resolve()
rust_preview = sys.argv[2:] == ["--rust-core"]
assert not sys.argv[2:] or rust_preview
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

base = f"http://127.0.0.1:{port}"
process = subprocess.Popen([str(exe), "--demo", "--port", str(port), *sys.argv[2:]],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, encoding="utf-8", errors="replace")
session_ready = threading.Event()
session = []
preview_ready = threading.Event()
parity_failed = threading.Event()
def read_console():
    for line in process.stdout:
        if "Rust policy preview enabled (Python parity guard active)." in line:
            preview_ready.set()
        if "Rust policy preview disabled after parity check" in line:
            parity_failed.set()
        match = re.search(r"#session=([A-Za-z0-9_-]{43})", line)
        if match:
            session.append(match.group(1))
            session_ready.set()
threading.Thread(target=read_console,daemon=True).start()
try:
    deadline = time.monotonic() + 60
    while True:
        if process.poll() is not None:
            raise RuntimeError(f"Launcher exited with {process.returncode}")
        try:
            with urlopen(base, timeout=1) as response:
                html = response.read().decode("utf-8")
            break
        except (OSError, TimeoutError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)
    assert "<title>CybWatch" in html
    assert session_ready.wait(15), "Executable did not print a private session link"
    token=session[0]
    assert preview_ready.is_set() == rust_preview, "Unexpected native preview startup"
    assert token not in html
    assert "CybWatch 0.3.3" in html
    for route in ["/api/targets", "/api/export", "/api/history/export", "/api/targets/export"]:
        try:
            urlopen(base+route,timeout=5).close()
            raise AssertionError("Anonymous API request was accepted")
        except HTTPError as exc:
            assert exc.code==403
    def authenticated(route, method="GET", body=None):
        headers={"X-CybWatch-Token":token,"Content-Type":"application/json"}
        data=None if body is None else json.dumps(body).encode("utf-8")
        return urlopen(Request(base+route,headers=headers,data=data,method=method),timeout=5)
    for route in ["/style.css", "/app.js"]:
        with urlopen(base + route, timeout=5) as response:
            assert len(response.read()) > 100
    with authenticated("/api/targets") as response:
        data = json.load(response)
    assert data["version"] == "0.3.3"
    assert data["demo"] is True and len(data["targets"]) >= 3
    assert all(t["host"].endswith(".test") for t in data["targets"])
    assert len(data["events"]) > 4 and any(e["alert"] for e in data["events"])
    assert any(e["kind"] == "certificate_changed" for e in data["events"])
    assert all(e["host"].endswith(".test") for e in data["events"])
    with authenticated("/api/history/export") as response:
        assert "history-DEMO" in response.headers["Content-Disposition"]
        assert b"certificate_changed" in response.read()
    with authenticated("/api/export") as response:
        assert "DEMO" in response.headers["Content-Disposition"]
        assert b".test" in response.read()
    with authenticated("/api/targets/export") as response:
        config=json.load(response)
    assert config["format"]=="cybwatch-targets" and config["demo"] is True
    assert all(set(t)=={"host","port","label","warn_days","paused"} for t in config["targets"])
    new={"format":"cybwatch-targets","schema_version":1,"demo":True,"targets":[
        {"host":"imported.example.test","port":443,"label":"Imported","warn_days":30,"paused":True}]}
    with authenticated("/api/targets/import","POST",new) as response:
        assert json.load(response)=={"added":1,"skipped":0}
    with authenticated("/api/targets") as response:
        target=next(t for t in json.load(response)["targets"] if t["host"]=="imported.example.test")
    assert target["paused"] and target["result"] is None
    with authenticated("/api/targets/"+target["id"]+"/resume","POST") as response:
        assert json.load(response)["paused"] is False
    with authenticated("/api/targets/"+target["id"]+"/pause","POST") as response:
        assert json.load(response)["paused"] is True
    assert not parity_failed.is_set(), "Unexpected native parity fallback"
    print("CybWatch: frozen Windows executable served web assets and processed synthetic data successfully. Native preview:", rust_preview)
finally:
    if process.poll() is None:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], check=False, capture_output=True)
        process.wait(timeout=15)
