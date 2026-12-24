"""Create a bounded, non-secret Windows build record from installed metadata.

The fixed-command install receipt and matching pip report bind this build to
its enforced TOFU wheel lock. This does not independently attest upstream
hashes, the bootstrapped pip, the OS/toolchain or a complete runtime SBOM.
"""
from __future__ import annotations

import argparse
import importlib.metadata as metadata
import json
import os
from pathlib import Path
import platform
import re
import sys
import sysconfig

from build_evidence import RUNTIME, BOOTSTRAP_PIP_VERSION, canonical, checked_distributions, read_constraints, check_runtime_inputs, sha256_file, verify_install_receipt


def installed_inventory(distributions):
    result = {}
    for d in distributions:
        name = canonical(d.metadata.get("Name", ""))
        if not name or name in result:
            raise ValueError("Missing or duplicate installed distribution name")
        result[name] = str(d.version)
    return result


def ci_context(env):
    sha = env.get("GITHUB_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("Expected an exact GitHub source commit")
    if env.get("GITHUB_ACTIONS") != "true" or env.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise ValueError("Expected hosted CI build context")
    run, attempt = env.get("GITHUB_RUN_ID", ""), env.get("GITHUB_RUN_ATTEMPT", "")
    if not re.fullmatch(r"[1-9][0-9]*", run) or not re.fullmatch(r"[1-9][0-9]*", attempt):
        raise ValueError("Expected GitHub run ID and attempt")
    return {"source_commit": sha,
            "ci": {"repository": env.get("GITHUB_REPOSITORY"), "workflow_ref": env.get("GITHUB_WORKFLOW_REF"),
                   "run_id": run, "run_attempt": attempt, "runner_os": env.get("RUNNER_OS"),
                   "runner_arch": env.get("RUNNER_ARCH"), "image_os": env.get("ImageOS"),
                   "image_version": env.get("ImageVersion")}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, choices=sorted(RUNTIME))
    parser.add_argument("--constraints", type=Path, default=Path("ci/windows-build-constraints.txt"))
    parser.add_argument("--artifact", required=True, type=Path)
    parser.add_argument("--notice-archive", required=True, type=Path)
    parser.add_argument("--pip-report", required=True, type=Path)
    parser.add_argument("--lock", type=Path, default=Path("ci/windows-build-lock.txt"))
    parser.add_argument("--install-receipt", type=Path, default=Path("pip-build-install-receipt.json"))
    parser.add_argument("--output", type=Path, default=Path("dist/BUILD-ENVIRONMENT.json"))
    parser.add_argument("--expected-python", default="3.12.10")
    args = parser.parse_args()
    if platform.python_version() != args.expected_python or sys.platform != "win32" or platform.machine().lower() not in {"amd64", "x86_64"}:
        raise ValueError("Unexpected CPython version or architecture for Windows release")
    constraints = read_constraints(args.constraints, args.project)
    check_runtime_inputs(Path("requirements.txt"), constraints, args.project)
    checked_distributions(constraints)
    inventory = installed_inventory(metadata.distributions())
    if any(inventory.get(name) != version for name, version in constraints.items()):
        raise ValueError("Installed inventory differs from constrained packages")
    extra = inventory.keys() - constraints.keys() - {"pip"}
    if extra or inventory.get("pip") != BOOTSTRAP_PIP_VERSION:
        raise ValueError(f"Untracked packages or unexpected CPython-provided pip in clean build environment: {sorted(extra)}")
    receipt, wheels = verify_install_receipt(args.install_receipt, args.project, args.constraints,
                                              args.lock, args.pip_report, os.environ)
    context = ci_context(os.environ)
    if context["ci"]["repository"] != f"CybSpark/{args.project}":
        raise ValueError("Unexpected repository for build evidence")
    project = args.project
    record = {
        **context, "format": 2, "project": project,
        "scope": "Exact Windows wheel versions and SHA-256 enforced using the TOFU lock and verified same-run install receipt. Not independent upstream attestation, a hash lock for CPython/bootstrap pip or OS/toolchain, a complete runtime SBOM, a signed attestation or a bit-for-bit reproducibility guarantee.",
        "python": sys.version, "platform": platform.platform(), "architecture": platform.machine(),
        "toolchain": {"python": platform.python_version(), "implementation": platform.python_implementation(),
                      "python_platform": sysconfig.get_platform(), "pip": inventory["pip"],
                      "pyinstaller": inventory["pyinstaller"]},
        "constraints": {"name": args.constraints.name, "sha256": receipt["constraints_sha256"], "hash_locked": True},
        "lock": {"name": receipt["lock_name"], "sha256": receipt["lock_sha256"], "hash_locked": True,
                 "basis": "TOFU from verified prior successful same-run official-wheel build evidence"},
        "install": {"method": receipt["method"], "required_flags": receipt["required_flags"],
                    "receipt_sha256": sha256_file(args.install_receipt), "pip_report_sha256": receipt["pip_report_sha256"],
                    "observed_wheel_count": receipt["observed_wheel_count"]},
        "packages": [{"name": name, "version": version,
                      "role": "runtime" if name in RUNTIME[project] else "build"}
                     for name, version in sorted(inventory.items())],
        "observed_wheels": wheels,
        "artifact": {"name": args.artifact.name, "sha256": sha256_file(args.artifact), "size": args.artifact.stat().st_size},
        "notice_archive": {"name": args.notice_archive.name, "sha256": sha256_file(args.notice_archive), "size": args.notice_archive.stat().st_size},
    }
    with args.output.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(record, f, indent=2, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main()
