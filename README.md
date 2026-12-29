![CybWatch — CybSpark](docs/cover.jpg)

# CybWatch

A lightweight, privacy-first TLS certificate monitor for system administrators and infrastructure engineers.

[English](README.md) · [Русский](README.ru.md) · [Design system](DESIGN.md)

[![Tests](https://github.com/CybSpark/CybWatch/actions/workflows/tests.yml/badge.svg)](https://github.com/CybSpark/CybWatch/actions)

CybWatch watches explicitly configured TLS endpoints, distinguishes certificate expiry from trust failures, and presents the results in a single local dashboard. No account, telemetry, database server or Grafana stack required.

## Features

- Monitor hostname/IP and custom TLS port, with a configurable warning threshold and durable per-target pause/resume.
- Back up target configuration as JSON and atomically merge it into another local monitor; no history, certificate metadata, session keys or runtime settings included.
- Keep expiry, hostname/chain validation and connectivity statuses separate.
- Automatic checks, on-demand refresh and a searchable dashboard.
- Persistent local event history (first results, status changes, certificate SHA-256 changes), alert filter and history CSV.
- Optional in-browser notifications for new alert or certificate-change events while the dashboard is open.
- CSV export with spreadsheet formula-injection protection.
- English and Russian interfaces, mobile-friendly layout.
- Local JSON storage, bounded five-worker checks and request handling, duplicate-target protection.

## Try it in 60 seconds

Download [demo.html](demo.html) (use GitHub’s download button) and open it locally in a modern browser. It is a stand-alone simulated dashboard with fictional .test targets and no network connections. Nothing is monitored in this preview. It simulates pause/resume and exports fictional target JSON, but cannot import local files.

For the real monitor on Windows, run `start-windows.cmd`; on Linux/macOS, run `sh start.sh`. The launcher installs the exact pinned dependency in its local virtual environment if missing or mismatched (installation or upgrade requires internet). Open the private dashboard URL printed in the console. For an isolated server-side demo, run `python cybwatch.py --demo`.

## Windows standalone executable (x64)

Download `CybWatch-Windows-x64.exe` and its SHA-256 checksum from [Releases](https://github.com/CybSpark/CybWatch/releases). No Python installation is needed for the executable. Double-click to start the local server and open its private session link in the browser. Keep the console window open while working; press Ctrl+C to stop the server. Targets are stored in `%LOCALAPPDATA%\\CybSpark\\CybWatch\\targets.json` by default; `--data` can override this.

The executable is **unsigned** and may trigger Windows SmartScreen. Verify its SHA-256 against the published manifest before running; follow your organization's software approval policy. It is built and smoke-tested on a Windows GitHub Actions runner. Command-line options remain available: `CybWatch-Windows-x64.exe --help`.

Choose v0.3.3 for target-only JSON backup/merge, pause/resume and history filters, with the local-session and storage protections introduced in v0.3.2.

## Screenshots

Actual v0.3.3 Chromium acceptance screenshots with **synthetic demo data** (CI run 51665565160); no real endpoints.

![CybWatch desktop dashboard](docs/cybwatch-desktop-v0.3.3.png)

[Mobile layout (Russian)](docs/cybwatch-mobile-v0.3.3.png)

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

Open the **private dashboard link** printed in the console (the key is in the URL fragment). Add a hostname you are authorized to monitor (default port 443). The first check is queued automatically. Select **Check active targets** for a manual refresh; paused targets are excluded. The default check interval is 15 minutes.

### Docker Compose (optional)
```bash
docker compose up -d --build
```
The web UI is published on host loopback only; use the private link printed by `docker compose logs cybwatch`. Targets persist in a named volume. The explicit container mode permits bridge traffic but all API calls still require the local session key. Stop with `docker compose down` (without `-v` if you want to retain targets). Docker configuration is provided but has not been runtime-tested in the development environment.

### Configuration
```bash
python cybwatch.py --port 8787 --interval 900 --data data/targets.json
```
`--interval` is measured in seconds (minimum 60). `--bind 0.0.0.0` is intended only for an isolated container with a loopback host mapping.

## Rust policy preview (opt-in)

Development branch only. Python is still the default backend and remains responsible for TLS, system trust, Unicode/IDNA normalization, certificate parsing, DNS, HTTP, storage and UI. The dependency-free Rust library calculates validity/trust status and expiry days, plans history events, and normalizes/validates bounded ASCII DNS hostnames and IPv4/IPv6 literals (including scoped addresses) in target addition, configuration import and saved-state validation. The ABI uses numeric facts, fingerprint presence/equality flags, and fixed-size ASCII endpoint input/output structures, with no raw pointers or callbacks. Python retains exact port-string parsing and all non-ASCII/IDNA processing. IPv4-mapped IPv6 spelling follows the actual Python runtime's convention (hex or dotted), including preserved scope spelling. Both accepted and rejected ASCII targets are checked against the unchanged Python reference before any configuration can be used. Every Rust result is compared to the Python reference; the first disagreement disables native decisions for the process, logs a generic warning and returns the reference result. Missing or incompatible libraries reject explicit opt-in rather than falsely reporting Rust enabled. The opt-in path retains the Python reference on every operation; the direct native result is not an end-to-end speed claim. CI records median times for Python, direct Rust FFI and guarded normalization plus complete 100-target configuration validation, using only synthetic endpoints.

Build in the checkout with a Rust toolchain (1.85+), then run:

```bash
cargo test --offline --locked --manifest-path rust-core/Cargo.toml
cargo build --release --offline --locked --manifest-path rust-core/Cargo.toml
python -B ci/run_rust_parity.py
python -B ci/benchmark_rust_policy.py
python cybwatch.py --demo --rust-core
```

Omit `--demo` for explicitly configured real targets; omit `--rust-core` for the unchanged Python backend. A Windows Rust-preview standalone build can be started as `CybWatch-Windows-x64.exe --demo --rust-core` or `CybWatch-Windows-x64.exe --rust-core`; it prints the private dashboard link and the active preview state in the console. The separate Rust policy notices archive identifies the exact native binary and toolchain notices discovered at build time. Existing release packages are unchanged. This first migration does not replace the TLS stack or imply full Rust/native-app support.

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

TLS validation uses the OS/Python trust store. If validation fails, CybWatch retrieves certificate metadata in a separate TLS-only connection without sending any application data. Such results always remain untrusted; the failed verification and the separately observed certificate may be from different handshakes. Healthy means the platform trust chain, hostname and time checks passed, not revocation/OCSP or application health verification. 

## Certificate history and alerts

A single check uses a shared deadline across bounded DNS and TLS connection work; a system DNS lookup already in progress may finish in a bounded daemon worker. Removing an endpoint cancels waiting checks; a connection already started may finish but its result is discarded. The dashboard caps active HTTP handlers and their connection lifetime. New POSIX storage directories are private and JSON is written through an exclusive temporary file with 0600 permissions. Use a user-owned private directory; on Windows use a private user directory with suitable ACLs. Invalid/oversized storage is refused rather than silently reset. Ambiguous Unicode hostnames (e.g. lossy IDNA mappings) must be entered as exact ASCII punycode; numeric IPv4 abbreviations are rejected. Only simple IPv6 scopes or numeric interface indices are accepted.

The **Certificate history & alerts** panel keeps the last 500 events across monitored targets, persisted in the same local `targets.json`. It records the first result for each target, status transitions (including entering the warning or expired state and recovery), and a change of actual observed SHA-256 certificate fingerprint. Repeated identical checks are not added as duplicate events. The initial result of an unhealthy check is an alert; status transitions into a non-healthy state also create alerts. A certificate change is a separate observation, not proof of successful renewal. Both the old and new SHA-256 fingerprints and expiration dates are available in the history CSV. An untrusted observed certificate is labeled as such.

A connection or handshake failure is recorded as `unreachable`, never as a certificate change. The last observed fingerprint is retained, so a different certificate after an outage is detected; old storage files are loaded without inventing retrospective events. Removing a target also removes its event history. Only the most recent 500 events are retained; export history before older events roll off.

The event journal and console output work while the local monitor process is running, even if the browser is closed. When the dashboard is open, **Notifications** requests browser permission for new alerts or certificate-change events. Opening a dashboard does not send notifications for the existing log. The app does not send email, Telegram, webhook or other off-device alerts. If the monitor is stopped or the computer sleeps, there are no new checks until the monitor is running again. The offline demo provides fictional events and makes no network requests.

## Target configuration backup and pause

Use **Targets JSON** to download a UTF-8 target configuration, or **Import JSON** to merge a file. The configuration contains only endpoints, labels, warning thresholds and pause states, not target IDs, prior results, certificate history, access keys, intervals or file paths. Review it before sharing: internal endpoint names and labels can still be sensitive.

Example configuration:

```json
{
  "format": "cybwatch-targets",
  "schema_version": 1,
  "demo": false,
  "targets": [
    {"host": "service.example.test", "port": 443, "label": "Service", "warn_days": 30, "paused": true}
  ]
}
```

- The import is limited to 128 KiB and 100 entries; the monitor also retains its 100-target total limit. Every entry is validated before any change. Duplicate endpoints within the file, bad or unexpected fields, wrong format/version and oversized imports are refused without modifying existing data.
- Import merges new endpoints only. Existing host/port pairs are skipped without changing their label, threshold, pause state, history or result. Duplicate comparison uses the normalized address. No replacement or deletion is performed.
- Confirm the import in the dashboard. New active endpoints are checked after a successful atomic save; new paused endpoints are not. Import only authorized targets.
- Static HTML demo exports fictional JSON with `"demo": true` and does not read local files. The locally running `--demo` accepts only demo configuration of reserved `.test` hosts and never connects to them. The real monitor refuses demo configurations.
- **Pause** retains the last observation and history, but excludes that endpoint from scheduled/manual checks, health counts and the active check action. Resume schedules a fresh observation and displays Pending (including after restart) until the matching new check is saved; the last observed values remain separately identifiable and do not count as current healthy/warning results. A completed failed check becomes Unreachable. Waiting work is canceled; a connection already underway may finish, but stale results are discarded even after a rapid resume. The target CSV marks paused and awaiting-refresh rows as Paused or Pending and includes a `last_status` field. Dates, days and trust on either row refer to its last observation, not current health.
- In the history panel, combine event kind, target and relative time filters. The displayed count reflects the filtered set among the last 500 stored events. History CSV always exports all retained events, not just the visible rows. Run only one monitor process per data file. Older versions do not honor pause state; do not run them against a paused target list if relying on the pause.

## Security and scope

This preview is intended for a **single trusted local operator**, not as a public or multi-tenant web service. It has no user accounts or supported remote administration. Keep the port local. Do not expose it directly on the Internet or a shared network. Access to targets may include internal services that you manage; use only authorized targets. The monitor opens a TLS handshake, not a vulnerability scanner or credential collector.

The dashboard validates local transport and Host, rejects mismatched browser origins, requires a fresh per-process session key for every API read, export and mutation, and uses a restrictive Content Security Policy. The key is printed only in the local console/session URL fragment and kept in the current browser tab's session storage; do not share it. A bare dashboard URL shows the session form and never embeds the key. Restarting invalidates old keys. Container mode is explicit and must retain loopback-only host publishing; this remains a single-operator tool, not a network service. The JSON file and history export may contain internal endpoint names, labels and certificate metadata. They are not encrypted; do not enter credentials or sensitive information into labels and review exports before sharing. CybWatch does not send telemetry or upload target data; DNS resolution and TLS handshakes (including SNI for DNS names) necessarily reveal endpoint names to network infrastructure. Browser notifications may be visible through operating-system notification history. Do not monitor unauthorized targets. A local attacker with access to the filesystem or process is outside its threat model.

## Tests

```bash
python -m unittest discover -s tests -v
node --check web/app.js
```
Tests cover target configuration validation, atomic rollback, pause persistence/stale-check isolation, authenticated import/export, input validation, status classification, persistence, migration, bounded event history, outage/recovery and actual fingerprint changes, CSV safety, certificate trust handling, API authorization, and a real local TLS handshake. The dashboard includes a Playwright end-to-end test in CI which exercises the table, filters, language controls, add/remove operations, current and history CSV exports, alert/change filters, and offline demo. Docker runtime validation remains pending.

## Roadmap

- Configurable email/webhook alerts with secure secret handling
- Optional custom trust roots and explicit SNI override
- Authenticated deployment for teams

No actual infrastructure targets, credentials, or organization details are included.

## Build evidence

Windows releases include original discovered wheel/runtime license notices, project license, SHA-256 and an observed build environment record. The clean builder uses version-pinned Windows wheels. The evidence is not a full runtime SBOM, signed attestation or hash-locked resolver.

**For subsequent Windows x64 builds (CPython 3.12.10):** ten wheel inputs are pinned by SHA-256 to the previously verified official-wheel set. CI requires those hashes and validates the actual install report. This is a trust-on-first-use lock, not an independent upstream signature; the previously published release is unchanged. Bootstrap pip, OS and compiler are outside the lock.
