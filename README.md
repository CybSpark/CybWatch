<div align="center">

![CybWatch — CybSpark](docs/cover.jpg)

# ◈ CybWatch

**Stay ahead of certificate expiry.**

A lightweight, privacy-first TLS certificate monitor for system administrators and infrastructure engineers.

[English](README.md) · [Русский](README.ru.md)

[![Tests](https://github.com/CybSpark/CybWatch/actions/workflows/tests.yml/badge.svg)](https://github.com/CybSpark/CybWatch/actions)

</div>

CybWatch watches explicitly configured TLS endpoints, distinguishes certificate expiry from trust failures, and presents the results in a single local dashboard. No account, telemetry, database server or Grafana stack required.

## Features

- Monitor hostname/IP and custom TLS port, with a configurable warning threshold.
- Keep expiry, hostname/chain validation and connectivity statuses separate.
- Automatic checks, on-demand refresh and a searchable dashboard.
- In-browser notifications for changes while the dashboard is open.
- CSV export with spreadsheet formula-injection protection.
- English and Russian interfaces, mobile-friendly layout.
- Local JSON storage, bounded five-worker checks, duplicate-target protection.

## Try it in 60 seconds

Download [demo.html](demo.html) (use GitHub’s download button) and open it locally in a modern browser. It is a stand-alone simulated dashboard with fictional .test targets and no network connections. Nothing is monitored in this preview.

For the real monitor on Windows, run `start-windows.cmd`; on Linux/macOS, run `sh start.sh`. The launcher installs dependencies into a local virtual environment if needed (first run requires internet). Open http://localhost:8787. For an isolated server-side demo, run `python cybwatch.py --demo`.

## Windows standalone executable (x64)

Download `CybWatch-Windows-x64.exe` and its SHA-256 checksum from [Releases](https://github.com/CybSpark/CybWatch/releases). No Python installation is needed for the executable. Double-click to start the local server and open http://127.0.0.1:8787. Keep the console window open while working; press Ctrl+C to stop the server. Targets are stored in `%LOCALAPPDATA%\\CybSpark\\CybWatch\\targets.json` by default; `--data` can override this.

The executable is **unsigned** and may trigger Windows SmartScreen. Verify its SHA-256 against the published manifest before running; follow your organization's software approval policy. It is built and smoke-tested on a Windows GitHub Actions runner. Command-line options remain available: `CybWatch-Windows-x64.exe --help`.

## Screenshots

Actual screenshots from the automated Chromium browser test using **synthetic demo data**.

![CybWatch desktop dashboard](docs/cybwatch-desktop.webp)

[Mobile layout (Russian)](docs/cybwatch-mobile.webp)

## Quick start

### Python (3.10+)
```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell, instead: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python cybwatch.py
```

Open **http://localhost:8787**. Add a hostname you are authorized to monitor (default port 443). The first check is queued automatically. Select **Check all** for a manual refresh. The default check interval is 15 minutes.

### Docker Compose (optional)
```bash
docker compose up -d --build
```
The web UI is bound to the host loopback address, and targets persist in a named volume. Stop with `docker compose down` (without `-v` if you want to retain targets). Docker configuration is provided but has not been runtime-tested in the development environment.

### Configuration
```bash
python cybwatch.py --port 8787 --interval 900 --data data/targets.json
```
`--interval` is measured in seconds (minimum 60). `--bind 0.0.0.0` is intended only for an isolated container with a loopback host mapping.

## What statuses mean

| Status | Meaning |
| --- | --- |
| Healthy | TLS chain and hostname verification succeeded; certificate outside warning window. |
| Expiring soon | Verified and expires within the configured threshold. |
| Expired | The inspected certificate's NotAfter time has passed. |
| Not yet valid | Certificate validity has not started. |
| Untrusted | TLS chain/hostname/validity verification failed; expiry may still be inspected. |
| Unreachable | Connection, handshake, or certificate parsing failed. |
| Pending | Check has not returned yet. |

TLS validation uses the OS/Python trust store. If validation fails, CybWatch retrieves certificate metadata in a separate TLS-only connection without sending any application data. Such results always remain untrusted. In-browser notifications require permission, only cover the open dashboard, and do not send email or chat messages. The server logs status transitions.

## Security and scope

This initial release is intended for a **single trusted local operator**, not as a public or multi-tenant web service. It has no login or remotely exposed admin API. Keep the port local. Do not expose it directly on the Internet or a shared network. Access to targets may include internal services that you manage; use only authorized targets. The monitor opens a TLS handshake, not a vulnerability scanner or credential collector.

The dashboard uses host checks, a per-process token for mutations, and a restrictive Content Security Policy. The JSON file is not an encrypted vault; do not enter credentials or sensitive information into labels. CybWatch does not send telemetry or upload target data. A local attacker with access to the filesystem or process is outside its threat model.

## Tests

```bash
python -m unittest discover -s tests -v
node --check web/app.js
```
Tests cover input validation, status classification, persistence, CSV safety, certificate trust handling, API authorization, and a real local TLS handshake. The dashboard includes a Playwright end-to-end test in CI which exercises the table, filters, language controls, add/remove operations, CSV export and offline demo. Docker runtime validation remains pending.

## Roadmap

- Configurable email/webhook alerts with secure secret handling
- Certificate history and renewal detection
- Optional custom trust roots and explicit SNI override
- Authenticated deployment for teams

No actual infrastructure targets, credentials, or organization details are included.
