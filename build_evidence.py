"""Read-only package metadata helpers for the Windows packaging jobs.

The constraints preserve versions observed in a successful build. They are NOT
hash locks. A pip installation report can supply observed wheel hashes, but is
not a signed provenance statement or a complete runtime SBOM.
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



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, choices=sorted(RUNTIME))
    parser.add_argument("--constraints", type=Path, default=Path("ci/windows-build-constraints.txt"))
    parser.add_argument("--requirements", type=Path, default=Path("requirements.txt"))
    parser.add_argument("--pip-report", type=Path)
    args = parser.parse_args()
    constraints = read_constraints(args.constraints, args.project)
    check_runtime_inputs(args.requirements, constraints, args.project)
    if args.pip_report is not None:
        wheels = pip_wheel_inventory(args.pip_report, constraints)
        print(f"Observed {len(wheels)} exact wheels with archive SHA-256 from the approved index; not a hash lock.")
    else:
        print("Windows exact dependency versions agree with direct runtime requirements.")


if __name__ == "__main__":
    main()
