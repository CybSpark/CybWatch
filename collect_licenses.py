"""Copy original license bytes from exact installed wheels; no dependency imports.

A notice collection is not a legal review or a complete runtime SBOM. The
manifest records licenses found, and any build-only packages with no detectable
notice. Required app runtime, Python and PyInstaller bootloader notices fail
closed. Dist-info nested paths retain attribution, including same-name files.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.metadata as metadata
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import zipfile

from build_evidence import RUNTIME, read_constraints, check_runtime_inputs, checked_distributions

MAX_FILE = 16 * 1024 * 1024
MAX_TOTAL = 96 * 1024 * 1024
MAX_ENTRIES = 4096
LICENSE_DIRS = {"licenses", "build_licenses", "third_party_licenses", "third-party-licenses"}
CODE_SUFFIXES = {".py", ".pyc", ".pyd", ".dll", ".exe", ".so", ".dylib", ".lib", ".js", ".wasm", ".bat", ".cmd", ".sh", ".ps1", ".msi", ".zip"}


def is_notice(record: str) -> bool:
    parts = record.replace("\\", "/").split("/")
    if not parts or PurePosixPath(parts[-1]).suffix.lower() in CODE_SUFFIXES:
        return False
    if re.match(r"^(licen[cs]e|copying|notice|copyright)(?:[._ -]|$)", parts[-1], re.I):
        return True
    dirs = parts[:-1]
    for i, part in enumerate(dirs):
        if part.lower() in LICENSE_DIRS:
            if part.lower() != "licenses" or any(p.lower().endswith(".dist-info") for p in dirs[:i]):
                return True
            # Some native wheel bundles keep a top-level uppercase LICENSES
            # tree, not the package's ordinary Python `licenses` code module.
            if part == "LICENSES":
                return True
    return False


def safe_record(record: str) -> PurePosixPath:
    if "\\" in record or "\x00" in record or len(record) > 1024:
        raise ValueError("Unsafe license RECORD path")
    parts = record.split("/")
    if (not parts or any(not p or p in {".", ".."} or re.search(r'[<>:"|?*\x00-\x1f]', p)
                         or p[-1] in {".", " "} or len(p) > 160
                         or p.split(".", 1)[0].upper() in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
                         for p in parts)):
        raise ValueError("Unsafe license RECORD component")
    return PurePosixPath(*parts)


def read_bounded(path: Path) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"License is not a regular file: {path.name}")
    with path.open("rb") as f:
        data = f.read(MAX_FILE + 1)
    if not data or len(data) > MAX_FILE:
        raise ValueError(f"Empty or oversized license: {path.name}")
    return data


def wheel_license(dist, entry, path: PurePosixPath) -> bytes:
    root = Path(dist.locate_file("")).resolve(strict=True)
    source = Path(dist.locate_file(entry))
    resolved = source.resolve(strict=True)
    # Wheel RECORD paths may legitimately include ../../Scripts, but license
    # candidates must be regular files contained within this installed root.
    if not resolved.is_relative_to(root) or source.is_symlink():
        raise ValueError(f"License escapes package root: {path.name}")
    if resolved != root.joinpath(*path.parts).resolve(strict=True):
        raise ValueError("License RECORD location disagrees with metadata")
    data = read_bounded(source)
    expected_size = getattr(entry, "size", None)
    expected_hash = getattr(entry, "hash", None)
    if expected_size is not None and expected_size != len(data):
        raise ValueError(f"License RECORD size mismatch: {path.name}")
    if expected_hash is not None:
        algo = expected_hash.mode
        if algo not in {"sha256", "sha384", "sha512"}:
            raise ValueError(f"Unsupported license RECORD hash: {path.name}")
        actual = base64.urlsafe_b64encode(hashlib.new(algo, data).digest()).decode("ascii").rstrip("=")
        if actual != expected_hash.value:
            raise ValueError(f"License RECORD hash mismatch: {path.name}")
    return data


def collect(project, constraints, own_license, python_root, project_notice=None, lookup=metadata.distribution):
    distros = checked_distributions(constraints, lookup)
    files = {}
    entries = []
    total = 0

    def add(destination, data, **attribution):
        nonlocal total
        # All conflicting source names remain separate. The original source
        # path is recorded in full, and case-insensitive collisions cannot
        # silently overwrite another notice in the Windows output tree.
        if destination.casefold() in destinations or len(files) >= MAX_ENTRIES:
            raise ValueError("Duplicate destination or excessive license inventory")
        total += len(data)
        if total > MAX_TOTAL:
            raise ValueError("License inventory exceeds bounded total size")
        destinations.add(destination.casefold())
        files[destination] = data
        entries.append({"path": destination, "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(), **attribution})

    destinations = set()
    add("project/LICENSE", read_bounded(own_license), source="project", original_path=own_license.name)
    if project_notice is not None:
        add("project/THIRD_PARTY_NOTICES.txt", read_bounded(project_notice), source="project", original_path=project_notice.name)
    python_root = python_root.resolve(strict=True)
    python_count = 0
    for basename in ("LICENSE.txt", "LICENSE"):
        source = python_root / basename
        if source.is_file():
            add(f"python/{basename}", read_bounded(source), source="CPython", original_path=basename)
            python_count += 1
    if not python_count:
        raise ValueError("CPython runtime license missing from base_prefix")

    inventory = []
    for name, dist in distros.items():
        count = 0
        seen = set()
        bootloader_exception = False
        for entry in sorted(dist.files or (), key=str):
            original = str(entry)
            if not is_notice(original):
                continue
            path = safe_record(original)
            if original in seen:
                raise ValueError(f"Duplicate license RECORD path for {name}")
            seen.add(original)
            data = wheel_license(dist, entry, path)
            # Keep each basename and a full original RECORD path in the
            # manifest; a digest directory distinguishes case/duplicate names.
            key = hashlib.sha256(original.encode("utf-8")).hexdigest()[:24]
            destination = f"packages/{name}/{constraints[name]}/{key}/{path.name}"
            add(destination, data, source="wheel", package=name, version=constraints[name], original_path=original)
            count += 1
            if name == "pyinstaller" and b"bootloader" in data.lower() and b"exception" in data.lower():
                bootloader_exception = True
        role = "runtime" if name in RUNTIME[project] else "build"
        required = role == "runtime" or name == "pyinstaller"
        if required and not count:
            raise ValueError(f"Required license notices missing for {name}=={constraints[name]}")
        if name == "pyinstaller" and not bootloader_exception:
            raise ValueError("PyInstaller bootloader exception text not found among wheel notices")
        item = {"name": name, "version": constraints[name], "role": role, "license_files": count,
                "status": "collected" if count else "build-only notice not found; manual review required"}
        if name == "pyinstaller":
            item["bootloader_exception_text_found"] = bootloader_exception
        inventory.append(item)
    manifest = {
        "format": 1, "project": project,
        "scope": "Exact original license files discovered in installed constrained wheels and CPython. Not a complete runtime SBOM or a license compliance certificate; bundled native components may require additional review.",
        "packages": inventory,
        "files": sorted(entries, key=lambda x: x["path"]),
    }
    files["NOTICE-MANIFEST.json"] = (json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    return files, manifest


def write_bundle(files, directory: Path, archive: Path):
    if directory.exists() or directory.is_symlink() or archive.exists() or archive.is_symlink():
        raise FileExistsError("Refusing to overwrite an existing notice output")
    made_directory = made_archive = False
    try:
        directory.mkdir(parents=False, exist_ok=False)
        made_directory = True
        for name, data in sorted(files.items()):
            target = directory.joinpath(*PurePosixPath(name).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as f:
                f.write(data)
        with archive.open("xb") as f:
            made_archive = True
            with zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED) as z:
                for name, data in sorted(files.items()):
                    zi = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                    zi.create_system = 3
                    zi.external_attr = 0o644 << 16
                    zi.compress_type = zipfile.ZIP_DEFLATED
                    z.writestr(zi, data)
        with zipfile.ZipFile(archive) as z:
            if z.testzip() is not None or z.namelist() != sorted(files):
                raise ValueError("Notice archive verification failed")
    except BaseException:
        if made_archive:
            archive.unlink(missing_ok=True)
        if made_directory:
            shutil.rmtree(directory)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, choices=sorted(RUNTIME))
    parser.add_argument("--constraints", type=Path, default=Path("ci/windows-build-constraints.txt"))
    parser.add_argument("--directory", type=Path, default=Path("third-party-licenses"))
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    constraints = read_constraints(args.constraints, args.project)
    check_runtime_inputs(Path("requirements.txt"), constraints, args.project)
    notice = Path("THIRD_PARTY_NOTICES.txt")
    if args.project == "CybShield" and not notice.is_file():
        raise ValueError("CybShield project third-party notice missing")
    files, manifest = collect(args.project, constraints, Path("LICENSE"), Path(sys.base_prefix),
                              project_notice=notice if notice.is_file() else None)
    archive = args.archive or Path(f"{args.project}-Third-Party-Licenses.zip")
    write_bundle(files, args.directory, archive)
    for item in manifest["packages"]:
        print(item["name"], item["version"], item["license_files"], item["status"])


if __name__ == "__main__":
    main()
