import itertools
import os
from datetime import datetime, timedelta, timezone
from unittest import TestCase
from unittest.mock import patch
import threading
import cybwatch
from native_policy import NativePolicy, STATUS_CODES, delta_us, library_path


class ParityFallbackTest(TestCase):
    def test_mismatch_and_error_disable_once(self):
        for callback in (lambda: "wrong", lambda: int("not integer")):
            native = NativePolicy.__new__(NativePolicy)
            native.active = True
            native.lock = threading.Lock()
            with self.assertLogs("cybwatch", "WARNING") as logs:
                self.assertEqual(native.guarded("safe", callback), "safe")
            self.assertFalse(native.active)
            self.assertEqual(len(logs.output), 1)
            # Disabled policy must not call native again.
            self.assertEqual(native.guarded("safe", lambda: self.fail("native reused")), "safe")

    def test_missing_library_explicit_opt_in_fails(self):
        with patch("native_policy.library_path", return_value=library_path().with_name("missing-library")):
            with self.assertRaisesRegex(ValueError, "absent"):
                NativePolicy()


class RustParityTest(TestCase):
    @classmethod
    def setUpClass(cls):
        if not library_path().exists() and os.environ.get("CYBWATCH_REQUIRE_RUST_TESTS") != "1":
            from unittest import SkipTest
            raise SkipTest("Rust preview library not built (run cargo build --release --offline --locked).")
        cls.native = NativePolicy()

    def test_exact_status_corpus(self):
        now = datetime(2026, 12, 24, 12, tzinfo=timezone.utc)
        d = 86_400_000_000
        boundaries = [-366*d, -31*d-1, -30*d, -d-1, -d, -d+1, -1,
                      0, 1, d-1, d, d+1, 29*d, 30*d-1, 30*d,
                      30*d+1, 31*d, 365*d-1, 365*d, 365*d+1, 366*d]
        count = 0
        with patch.object(cybwatch, "RUST_POLICY", self.native):
            for start_us, end_us, trusted, warn in itertools.product(
                [-d, -1, 0, 1, d], boundaries, [False, True], [1, 7, 30, 365]
            ):
                start, end = (now + timedelta(microseconds=start_us),
                              now + timedelta(microseconds=end_us))
                expected = cybwatch.classify_reference(start, end, now, trusted, warn)
                self.assertEqual(self.native.classify(delta_us(start-now),delta_us(end-now),trusted,warn),
                                 expected, (start_us, end_us, trusted, warn))
                self.assertEqual(cybwatch.classify(start, end, now, trusted, warn), expected)
                count += 1
        self.assertEqual(count, 840)
        self.assertTrue(self.native.active)

    def test_all_status_history_transitions(self):
        # Certificate strings remain in Python; only presence/equality are passed to Rust.
        a, b = {"fingerprint": "a"*64}, {"fingerprint": "b"*64}
        count = 0
        with patch.object(cybwatch, "RUST_POLICY", self.native):
            for previous, current, previous_cert, cert in itertools.product(
                STATUS_CODES.keys(), list(STATUS_CODES.keys())[1:], [None, a], [None, a, b]
            ):
                if current == "unreachable" and cert is not None:
                    continue
                equal = bool(previous_cert and cert and previous_cert["fingerprint"] == cert["fingerprint"])
                expected = cybwatch.event_plan_reference(previous,current,previous_cert,cert)
                self.assertEqual(self.native.events(previous,current,bool(previous_cert),bool(cert),equal),expected)
                self.assertEqual(cybwatch.event_plan(previous,current,previous_cert,cert),expected)
                count += 1
        self.assertEqual(count,224)
        self.assertTrue(self.native.active)
