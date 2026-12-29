"""Run the actual Python monitor regression suite with Rust opt-in enabled."""
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cybwatch
from native_policy import NativePolicy

os.environ["CYBWATCH_REQUIRE_RUST_TESTS"] = "1"
native = NativePolicy()
cybwatch.RUST_POLICY = native
suite = unittest.defaultTestLoader.discover(str(Path(__file__).resolve().parents[1] / "tests"))
result = unittest.TextTestRunner(verbosity=2).run(suite)
unexpected_skips = [(str(test), reason) for test, reason in result.skipped
                    if not (os.name == "nt" and reason == "POSIX symlink and mode test")]
if not result.wasSuccessful() or unexpected_skips or not native.active:
    raise SystemExit("Native parity acceptance failed, skipped checks, or fallback occurred.")
print("Rust policy remained active throughout full Python monitor regression suite.")
