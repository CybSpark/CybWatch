"""Exercise the actual frozen Windows executable, not the Python source."""
import io
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from urllib.request import urlopen, Request
import zipfile


exe = Path(sys.argv[1]).resolve()
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

base = f"http://127.0.0.1:{port}"
process = subprocess.Popen([str(exe), "--demo", "--port", str(port)])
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
    assert "__TOKEN__" not in html
    for route in ["/style.css", "/app.js"]:
        with urlopen(base + route, timeout=5) as response:
            assert len(response.read()) > 100
    with urlopen(base + "/api/targets", timeout=5) as response:
        data = json.load(response)
    assert data["demo"] is True and len(data["targets"]) >= 3
    assert all(t["host"].endswith(".test") for t in data["targets"])
    assert len(data["events"]) > 4 and any(e["alert"] for e in data["events"])
    assert any(e["kind"] == "certificate_changed" for e in data["events"])
    assert all(e["host"].endswith(".test") for e in data["events"])
    with urlopen(base + "/api/history/export",timeout=5) as response:
        assert "history-DEMO" in response.headers["Content-Disposition"]
        assert b"certificate_changed" in response.read()
    with urlopen(base + "/api/export", timeout=5) as response:
        assert "DEMO" in response.headers["Content-Disposition"]
        assert b".test" in response.read()
    print("CybWatch: frozen Windows executable served web assets and processed synthetic data successfully.")
finally:
    if process.poll() is None:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], check=False, capture_output=True)
        process.wait(timeout=15)
