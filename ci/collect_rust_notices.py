"""Record native policy binary and original Rust toolchain license notices.

This supplements, not replaces, the existing Python wheel notices/SBOM caveat.
No network, package install or third-party code is invoked here.
"""
from pathlib import Path
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile


def output(*args):
    return subprocess.check_output(args, text=True, timeout=30).strip()


def main():
    dll = Path(sys.argv[1])
    target = Path("rust-preview-notices")
    archive = Path("CybWatch-Rust-Policy-Notices.zip")
    # Keep the actual local toolchain's notices, not a guessed reference license.
    sysroot = Path(output("rustc", "--print", "sysroot")).resolve(strict=True)
    roots = [sysroot, sysroot / "share" / "doc" / "rust",
             sysroot / "share" / "doc" / "rust" / "html",
             sysroot / "lib" / "rustlib" / "src" / "rust"]
    found = {}
    for root in roots:
        if not root.is_dir():
            continue
        for path in sorted(root.iterdir()):
            if (not path.is_file() or path.is_symlink()
                    or not re.match(r"^(LICENSE|COPYRIGHT|COPYING|NOTICE)(?:[._-]|$)", path.name, re.I)):
                continue
            if not 0 < path.stat().st_size <= 16 * 1024 * 1024:
                raise ValueError("Invalid Rust notice size")
            found["toolchain/" + path.relative_to(sysroot).as_posix()] = path.read_bytes()
    if not any(b"Apache License" in data for data in found.values()):
        raise ValueError("Rust Apache-2.0 toolchain notice not discovered")
    if not any(b"Permission is hereby granted" in data for data in found.values()):
        raise ValueError("Rust MIT toolchain notice not discovered")
    if not re.fullmatch(r"[a-f0-9]{40}", os.environ.get("GITHUB_SHA", "")):
        raise ValueError("Expected exact CI source SHA")
    if not dll.is_file() or dll.is_symlink() or not 0 < dll.stat().st_size <= 16 * 1024 * 1024:
        raise ValueError("Missing or invalid native policy binary")
    record = {
        "scope": "Native preview binary and discovered local Rust toolchain license notices; not a complete native-runtime SBOM or a signed attestation.",
        "source_commit": os.environ["GITHUB_SHA"],
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "rustc": output("rustc", "-vV"),
        "cargo": output("cargo", "-V"),
        "binary": {"name": dll.name, "size": dll.stat().st_size,
                   "sha256": hashlib.sha256(dll.read_bytes()).hexdigest()},
        "notices": [{"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                    for name, data in sorted(found.items())],
    }
    found["RUST-POLICY-BUILD.json"] = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
    target.mkdir(exist_ok=False)
    for name, data in found.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as z:
        for name, data in sorted(found.items()):
            z.writestr(name, data)
    with zipfile.ZipFile(archive) as z:
        if z.testzip() is not None or any(z.read(name) != data for name, data in found.items()):
            raise ValueError("Rust notice archive validation failed")


if __name__ == "__main__":
    main()
