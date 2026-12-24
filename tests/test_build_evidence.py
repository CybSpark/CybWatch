"""Synthetic offline tests; no installed runtime package imports or network."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
import zipfile

import build_evidence as evidence
import collect_licenses as collector
import record_build_environment as environment


class FakeEntry:
    def __init__(self, path, data, wrong_hash=False):
        self.path = path
        self.size = len(data)
        value = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        self.hash = SimpleNamespace(mode="sha256", value=("bad" if wrong_hash else value))

    def __str__(self):
        return self.path


class FakeDist:
    def __init__(self, root, name, version):
        self.root = root
        self.metadata = {"Name": name}
        self.version = version
        self.files = []

    def locate_file(self, entry):
        return self.root / str(entry)

    def put(self, rel, data=b"Exact fictional license notice\n", wrong_hash=False):
        entry = FakeEntry(rel, data, wrong_hash)
        target = self.locate_file(entry)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        self.files.append(entry)
        return entry


class NoticeTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = "CybShield"
        self.constraints = {name: "1.0" for name in sorted(evidence.RUNTIME[self.project] | evidence.BUILD)}
        self.dists = {}
        for name in self.constraints:
            path = self.root / "wheels" / name
            path.mkdir(parents=True)
            self.dists[name] = FakeDist(path, name, "1.0")
            if name in evidence.RUNTIME[self.project]:
                self.dists[name].put(f"{name}-1.0.dist-info/licenses/LICENSE")
        self.dists["pyinstaller"].put("pyinstaller-1.0.dist-info/licenses/COPYING.txt", b"Synthetic bootloader exception text")
        self.own = self.root / "LICENSE"
        self.own.write_bytes(b"Project MIT license fixture\n")
        self.py = self.root / "python"
        self.py.mkdir()
        (self.py / "LICENSE.txt").write_bytes(b"CPython license fixture\n")

    def collect(self):
        return collector.collect(self.project, self.constraints, self.own, self.py, lookup=self.dists.__getitem__)

    def test_nested_same_basename_and_distinct_source_attribution(self):
        d = self.dists["pypdfium2"]
        d.put("pypdfium2-1.0.dist-info/licenses/BUILD_LICENSES/one/LICENSE.txt", b"first")
        d.put("pypdfium2-1.0.dist-info/licenses/BUILD_LICENSES/two/LICENSE.txt", b"second")
        # Ordinary runtime source in a package named licenses is not a notice.
        self.dists["packaging"].put("packaging/licenses/__init__.py", b"not a license")
        files, manifest = self.collect()
        files2, manifest2 = self.collect()
        self.assertEqual(files, files2)
        self.assertEqual(manifest, manifest2)
        entries = [e for e in manifest["files"] if e.get("package") == "pypdfium2"]
        selected = [e for e in entries if e["original_path"].endswith("LICENSE.txt")]
        self.assertEqual(len(selected), 2)
        self.assertNotEqual(selected[0]["path"].casefold(), selected[1]["path"].casefold())
        self.assertEqual({files[e["path"]] for e in selected}, {b"first", b"second"})
        self.assertIn("project/LICENSE", files)
        self.assertIn("python/LICENSE.txt", files)
        self.assertFalse(any("__init__.py" in e.get("original_path", "") for e in manifest["files"]))
        packaging = next(e for e in manifest["packages"] if e["name"] == "packaging")
        self.assertIn("manual review required", packaging["status"])
        out = self.root / "third-party-licenses"
        z = self.root / "notices.zip"
        collector.write_bundle(files, out, z)
        with zipfile.ZipFile(z) as archive:
            self.assertIsNone(archive.testzip())
            self.assertEqual(archive.namelist(), sorted(files))
            self.assertEqual(archive.read("project/LICENSE"), self.own.read_bytes())
        old = z.read_bytes()
        with self.assertRaises(FileExistsError):
            collector.write_bundle(files, out, z)
        self.assertEqual(z.read_bytes(), old)
        z2 = self.root / "notices2.zip"
        collector.write_bundle(files, self.root / "notices2", z2)
        self.assertEqual(z2.read_bytes(), old)

    def test_required_runtime_notice_missing(self):
        self.dists["pypdfium2"].files.clear()
        with self.assertRaisesRegex(ValueError, "Required license notices missing"):
            self.collect()

    def test_python_and_pyinstaller_bootloader_required(self):
        (self.py / "LICENSE.txt").unlink()
        with self.assertRaisesRegex(ValueError, "CPython runtime license missing"):
            self.collect()
        (self.py / "LICENSE.txt").write_bytes(b"Python")
        d = self.dists["pyinstaller"]
        d.files.clear()
        d.put("pyinstaller-1.0.dist-info/licenses/COPYING.txt", b"No marker")
        with self.assertRaisesRegex(ValueError, "bootloader exception"):
            self.collect()

    def test_archive_record_escape_and_hash_mismatch(self):
        d = self.dists["pypdf"]
        d.put("pypdf-1.0.dist-info/licenses/extra.txt", b"license", wrong_hash=True)
        with self.assertRaisesRegex(ValueError, "RECORD hash mismatch"):
            self.collect()
        d.files.pop()
        d.files.append(FakeEntry("../LICENSE", b"foreign"))
        with self.assertRaisesRegex(ValueError, "Unsafe license RECORD"):
            self.collect()

    def test_version_mismatch_and_duplicates(self):
        self.dists["pypdf"].version = "99.0"
        with self.assertRaisesRegex(ValueError, "does not match exact constraint"):
            self.collect()
        self.dists["pypdf"].version = "1.0"
        self.dists["pypdf"].files *= 2
        with self.assertRaisesRegex(ValueError, "Duplicate license RECORD path"):
            self.collect()


class BuildEvidenceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_exact_constraints_and_direct_requirements(self):
        values = {name: "1.0" for name in sorted(evidence.RUNTIME["CybWatch"] | evidence.BUILD)}
        file = self.root / "constraints.txt"
        file.write_text("\n".join(f"{n}=={v}" for n,v in values.items()), encoding="utf-8")
        self.assertEqual(evidence.read_constraints(file, "CybWatch"), values)
        req = self.root / "requirements.txt"
        req.write_text("cryptography==1.0\n", encoding="utf-8")
        evidence.check_runtime_inputs(req, values, "CybWatch")
        req.write_text("cryptography==2.0\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "diverge"):
            evidence.check_runtime_inputs(req, values, "CybWatch")
        file.write_text("cryptography>=1.0", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "exact name==version"):
            evidence.read_constraints(file, "CybWatch")

    def test_sanitized_pip_report_not_a_lock(self):
        entry = {"metadata":{"name":"Package","version":"1.0"},"download_info":{
            "url":"https://files.pythonhosted.org/packages/aa/package-1.0-py3-none-any.whl",
            "archive_info":{"hashes":{"sha256":"a"*64}}}}
        report = self.root / "report.json"
        def write():
            report.write_text(json.dumps({"version":"1","install":[entry]}), encoding="utf-8")
        write()
        self.assertEqual(evidence.pip_wheel_inventory(report, {"package":"1.0"}), [
            {"name":"package","version":"1.0","wheel":"package-1.0-py3-none-any.whl",
             "origin_host":"files.pythonhosted.org","sha256":"a"*64}])
        entry["download_info"]["url"] += "?secret=do-not-publish"
        write()
        with self.assertRaisesRegex(ValueError, "Unapproved wheel origin"):
            evidence.pip_wheel_inventory(report, {"package":"1.0"})
        entry["download_info"]["url"] = "https://files.pythonhosted.org/package-1.0.tar.gz"
        write()
        with self.assertRaisesRegex(ValueError, "Missing wheel filename"):
            evidence.pip_wheel_inventory(report, {"package":"1.0"})

    def test_hosted_ci_context_minimum_and_no_secrets(self):
        env = {"GITHUB_ACTIONS":"true", "RUNNER_ENVIRONMENT":"github-hosted", "GITHUB_SHA":"a"*40,
               "GITHUB_RUN_ID":"123", "GITHUB_RUN_ATTEMPT":"2", "GITHUB_REPOSITORY":"CybSpark/CybWatch",
               "ImageOS":"windows-2025", "ImageVersion":"synthetic", "GH_TOKEN":"not exported"}
        result = environment.ci_context(env)
        self.assertEqual(result["source_commit"], "a"*40)
        self.assertEqual(result["ci"]["run_attempt"], "2")
        self.assertNotIn("GH_TOKEN", json.dumps(result))
        self.assertNotIn("not exported", json.dumps(result))
        env["GITHUB_SHA"]="main"
        with self.assertRaisesRegex(ValueError, "exact GitHub source commit"):
            environment.ci_context(env)


if __name__ == "__main__":
    unittest.main()
