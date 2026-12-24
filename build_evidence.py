"""Read-only package metadata helpers for the Windows packaging jobs.

Version constraints and strict hash lock must agree. The lock is TOFU from the
previous verified same-run official-wheel evidence, not independent upstream
attestation. The install receipt is not a signed statement or full runtime SBOM.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata as metadata
import json
from pathlib import Path, PurePosixPath
import re
from urllib.parse import unquote, urlsplit

RUNTIME = {
    "CybWatch": {"cryptography", "cffi", "pycparser"},
    "CybShield": {"pypdf", "pypdfium2", "pillow"},
}
DIRECT_RUNTIME = {"CybWatch": {"cryptography"}, "CybShield": RUNTIME["CybShield"]}
LOCK_FLAGS = ("--require-hashes", "--only-binary=:all:", "--no-deps")
LOCK_METHOD = "pip-install-require-hashes"
BOOTSTRAP_PIP_VERSION = "25.0.1"
BUILD = {
    "altgraph", "packaging", "pefile", "pyinstaller", "pyinstaller-hooks-contrib",
    "pywin32-ctypes", "setuptools",
}


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def exact_pins(path: Path) -> dict[str, str]:
    result = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.+!_-]*)", line)
        if not m:
            raise ValueError(f"Expected a single exact name==version at constraints line {number}")
        name, version = canonical(m[1]), m[2]
        if name in result:
            raise ValueError(f"Duplicate constraint: {name}")
        result[name] = version
    return dict(sorted(result.items()))


def read_constraints(path: Path, project: str) -> dict[str, str]:
    result = exact_pins(path)
    expected = RUNTIME[project] | BUILD
    if result.keys() != expected:
        raise ValueError(f"Constraint package set differs: missing={sorted(expected-result.keys())}, extra={sorted(result.keys()-expected)}")
    return result


def read_hash_lock(path: Path, constraints: dict[str, str]) -> dict[str, str]:
    # Deliberately allow exactly one hash per exact version and no pip options,
    # inclusions, continuations, URLs, markers, extras or additional candidates.
    raw = path.read_bytes()
    if len(raw) > 64 * 1024 or re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", raw) or b"\\" in raw:
        raise ValueError("Invalid or oversized lock file")
    hashes = {}
    for number, line in enumerate(raw.decode("ascii").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.+!_-]*) --hash=sha256:([a-f0-9]{64})", line)
        if not m:
            raise ValueError(f"Expected a single exact name==version and SHA-256 at lock line {number}")
        name, version, digest = canonical(m[1]), m[2], m[3]
        if name in hashes or constraints.get(name) != version:
            raise ValueError(f"Duplicate or unexpected lock version: {name}")
        hashes[name] = digest
    if hashes.keys() != constraints.keys():
        raise ValueError(f"Lock missing constrained packages: {sorted(constraints.keys()-hashes.keys())}")
    return dict(sorted(hashes.items()))


def verify_locked_wheels(wheels: list[dict], lock: dict[str, str]):
    observed = {}
    for wheel in wheels:
        name = wheel["name"]
        if name in observed or lock.get(name) != wheel["sha256"]:
            raise ValueError(f"Observed wheel hash differs from lock: {name}")
        filename = wheel["wheel"]
        parts = filename.split("-")
        if (wheel["origin_host"] != "files.pythonhosted.org" or len(parts) < 5
                or canonical(parts[0]) != name or parts[1] != wheel["version"]
                or not filename.endswith(("-any.whl", "-win_amd64.whl"))):
            raise ValueError(f"Observed wheel does not match the official Windows lock target: {name}")
        observed[name] = wheel["sha256"]
    if observed != lock:
        raise ValueError("Observed wheel set differs from hash lock")


def check_runtime_inputs(path: Path, constraints, project: str):
    expected = {name: constraints[name] for name in DIRECT_RUNTIME[project]}
    if exact_pins(path) != expected:
        raise ValueError("Direct runtime requirements diverge from Windows build constraints")


def checked_distributions(constraints, lookup=metadata.distribution):
    result = {}
    for name, version in constraints.items():
        dist = lookup(name)
        if canonical(dist.metadata.get("Name", "")) != name or dist.version != version:
            raise ValueError(f"Installed distribution does not match exact constraint: {name}=={version}")
        result[name] = dist
    return result


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def pip_wheel_inventory(report_path: Path, constraints: dict[str, str]) -> list[dict]:
    # Publish only non-sensitive wheel name, version, origin host and hash.
    # Never copy arbitrary pip report URLs, user info or query parameters.
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report.get("version") != "1" or not isinstance(report.get("install"), list):
        raise ValueError("Unsupported pip installation report")
    result = {}
    for entry in report["install"]:
        meta = entry["metadata"]
        name, version = canonical(meta["name"]), meta["version"]
        if name in result or constraints.get(name) != version:
            raise ValueError(f"Unexpected or duplicate pip report package: {name}")
        info = entry["download_info"]
        url = urlsplit(info["url"])
        if (url.scheme != "https" or url.hostname not in {"files.pythonhosted.org", "pypi.org"}
                or url.username is not None or url.password is not None or url.query or url.fragment
                or url.port not in (None, 443)):
            raise ValueError(f"Unapproved wheel origin for {name}")
        wheel = PurePosixPath(unquote(url.path)).name
        digest = info.get("archive_info", {}).get("hashes", {}).get("sha256", "")
        if (not re.fullmatch(r"[A-Za-z0-9_.+-]+\.whl", wheel)
                or not re.fullmatch(r"[a-fA-F0-9]{64}", digest)):
            raise ValueError(f"Missing wheel filename or SHA-256 for {name}")
        result[name] = {"name": name, "version": version, "wheel": wheel,
                        "origin_host": url.hostname, "sha256": digest.lower()}
    if result.keys() != constraints.keys():
        raise ValueError(f"Pip report missing constrained wheels: {sorted(constraints.keys()-result.keys())}")
    return [result[name] for name in sorted(result)]



def install_context(env, project: str):
    sha = env.get("GITHUB_SHA", "")
    run, attempt = env.get("GITHUB_RUN_ID", ""), env.get("GITHUB_RUN_ATTEMPT", "")
    if (env.get("GITHUB_ACTIONS") != "true" or env.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or env.get("GITHUB_REPOSITORY") != f"CybSpark/{project}"
            or env.get("RUNNER_OS") != "Windows" or env.get("RUNNER_ARCH") != "X64"
            or not re.fullmatch(r"[0-9a-f]{40}", sha)
            or not re.fullmatch(r"[1-9][0-9]*", run) or not re.fullmatch(r"[1-9][0-9]*", attempt)):
        raise ValueError("Hash-locked install requires exact hosted Windows x64 CI context")
    return {"repository": env["GITHUB_REPOSITORY"], "source_commit": sha,
            "run_id": run, "run_attempt": attempt}


def expected_install_receipt(project, constraints_path, lock_path, report_path, env):
    """Recompute the evidence bound to a successful fixed-command invocation."""
    constraints = read_constraints(constraints_path, project)
    lock = read_hash_lock(lock_path, constraints)
    wheels = pip_wheel_inventory(report_path, constraints)
    verify_locked_wheels(wheels, lock)
    receipt = {"format": 1, "project": project, "context": install_context(env, project),
               "method": LOCK_METHOD, "required_flags": list(LOCK_FLAGS), "hash_locked": True,
               "constraints_sha256": sha256_file(constraints_path),
               "lock_name": lock_path.name, "lock_sha256": sha256_file(lock_path),
               "pip_report_sha256": sha256_file(report_path), "observed_wheel_count": len(wheels)}
    return receipt, wheels


def verify_install_receipt(receipt_path, project, constraints_path, lock_path, report_path, env):
    if not receipt_path.is_file() or receipt_path.is_symlink():
        raise ValueError("Successful hash-enforced install receipt missing")
    expected, wheels = expected_install_receipt(project, constraints_path, lock_path, report_path, env)
    actual = json.loads(receipt_path.read_text(encoding="utf-8"))
    if actual != expected or actual.get("hash_locked") is not True:
        raise ValueError("Hash-enforced install receipt mismatches exact run, lock, pip report or required flags")
    return expected, wheels


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, choices=sorted(RUNTIME))
    parser.add_argument("--constraints", type=Path, default=Path("ci/windows-build-constraints.txt"))
    parser.add_argument("--requirements", type=Path, default=Path("requirements.txt"))
    parser.add_argument("--lock", type=Path, default=Path("ci/windows-build-lock.txt"))
    parser.add_argument("--pip-report", type=Path)
    args = parser.parse_args()
    constraints = read_constraints(args.constraints, args.project)
    check_runtime_inputs(args.requirements, constraints, args.project)
    lock = read_hash_lock(args.lock, constraints)
    if args.pip_report is not None:
        wheels = pip_wheel_inventory(args.pip_report, constraints)
        verify_locked_wheels(wheels, lock)
        print(f"Observed {len(wheels)} exact wheel hashes match the lock. Report comparison alone does not establish an enforced installation.")
    else:
        print("Windows version constraints, direct runtime requirements and strict hash lock agree.")


if __name__ == "__main__":
    main()
