"""Hosted Windows packaging: fixed hash-enforced pip invocation and receipt.

Only this first-party wrapper issues an install receipt, after checking the
subprocess succeeded and all recorded wheel hashes match the committed lock.
The receipt is same-run build evidence, not a signed upstream attestation.
"""
from __future__ import annotations

import argparse
import importlib.metadata as metadata
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

from build_evidence import (RUNTIME, LOCK_FLAGS, BOOTSTRAP_PIP_VERSION, canonical,
                            install_context, read_constraints, read_hash_lock,
                            check_runtime_inputs, expected_install_receipt, sha256_file)


def locked_install_command(venv_python: Path, lock: Path, report: Path):
    return [str(venv_python), "-I", "-m", "pip", "--isolated", "--disable-pip-version-check",
            "install", "--index-url", "https://pypi.org/simple", "--no-input", "--no-cache-dir",
            *LOCK_FLAGS, "--report", str(report), "-r", str(lock)]


def run_locked_install(project, venv_python, constraints_path, lock_path, requirements,
                       report_path, receipt_path, env, run=subprocess.run):
    install_context(env, project)
    constraints = read_constraints(constraints_path, project)
    read_hash_lock(lock_path, constraints)
    check_runtime_inputs(requirements, constraints, project)
    if any(p.exists() or p.is_symlink() for p in (report_path, receipt_path)):
        raise FileExistsError("Refusing stale pip report or install receipt")
    before = (sha256_file(constraints_path), sha256_file(lock_path), sha256_file(requirements))
    # Never infer hash enforcement just because a report happens to match.
    # This command is fixed, and a real nonzero pip exit propagates unchanged.
    run(locked_install_command(venv_python, lock_path, report_path), check=True)
    after = (sha256_file(constraints_path), sha256_file(lock_path), sha256_file(requirements))
    if before != after:
        raise ValueError("Dependency inputs changed during hash-enforced installation")
    if not report_path.is_file() or report_path.is_symlink():
        raise ValueError("Successful pip invocation did not produce its report")
    receipt, _ = expected_install_receipt(project, constraints_path, lock_path, report_path, env)
    with receipt_path.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(receipt, f, indent=2, sort_keys=True)
        f.write("\n")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, choices=sorted(RUNTIME))
    args = parser.parse_args()
    install_context(os.environ, args.project)
    if (sys.platform != "win32" or platform.python_version() != "3.12.10"
            or platform.python_implementation() != "CPython" or platform.machine().lower() not in {"amd64", "x86_64"}):
        raise ValueError("Expected exact Windows x64 CPython 3.12.10 base interpreter")
    # Workflow creates this venv only after verifying the clean path is absent.
    # Read its bootstrap metadata with the base Python, without importing pip.
    venv = Path(".venv-build")
    python = venv / "Scripts/python.exe"
    if venv.is_symlink() or not (venv / "pyvenv.cfg").is_file() or not python.is_file() or python.is_symlink():
        raise ValueError("Fresh build virtual environment unavailable")
    boot = [(canonical(d.metadata.get("Name", "")), d.version)
            for d in metadata.distributions(path=[str(venv / "Lib/site-packages")])]
    if boot != [("pip", BOOTSTRAP_PIP_VERSION)]:
        raise ValueError("Unexpected or non-fresh CPython-provided pip bootstrap")
    receipt = run_locked_install(args.project, python.resolve(strict=True), Path("ci/windows-build-constraints.txt"),
                                 Path("ci/windows-build-lock.txt"), Path("requirements.txt"),
                                 Path("pip-build-install.json"), Path("pip-build-install-receipt.json"), os.environ)
    print(f"Hash-enforced pip invocation succeeded; {receipt['observed_wheel_count']} observed official wheel hashes match the lock.")


if __name__ == "__main__":
    main()
