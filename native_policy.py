"""Fixed-path opt-in native policy; Python remains a live parity guard."""
from __future__ import annotations

import ctypes
import logging
from pathlib import Path
import sys
import threading

STATUS_CODES = {
    None: 0, "healthy": 1, "warning": 2, "expired": 3,
    "not_yet_valid": 4, "untrusted": 5, "unreachable": 6,
}
CODE_STATUS = {value: key for key, value in STATUS_CODES.items()}
FIRST, STATUS, CERTIFICATE, ALERT, REMEMBER = 1, 2, 4, 8, 16
LOG = logging.getLogger("cybwatch")


def delta_us(delta):
    return ((delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds)


def library_path():
    root = Path(__file__).resolve().parent
    if sys.platform == "win32":
        filename = "cybwatch_policy.dll"
    elif sys.platform == "darwin":
        filename = "libcybwatch_policy.dylib"
    else:
        filename = "libcybwatch_policy.so"
    if getattr(sys, "frozen", False):
        # The executable's fixed PyInstaller extraction tree, never CWD/PATH.
        return root / "native" / filename
    return root / "rust-core" / "target" / "release" / filename


class NativePolicy:
    def __init__(self):
        path = library_path()
        if not path.is_file() or path.is_symlink():
            raise ValueError("Rust policy library is absent; build the preview first.")
        lib = ctypes.CDLL(str(path))
        abi = lib.cw_policy_abi
        abi.argtypes, abi.restype = [], ctypes.c_uint32
        if abi() != 1:
            raise ValueError("Unsupported Rust policy ABI.")
        self.lib = lib
        self.class_fn = lib.cw_classify
        self.class_fn.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_uint8, ctypes.c_uint16]
        self.class_fn.restype = ctypes.c_int64
        self.event_fn = lib.cw_events
        self.event_fn.argtypes = [ctypes.c_uint8] * 5
        self.event_fn.restype = ctypes.c_uint32
        self.lock = threading.Lock()
        self.active = True
        if (self.classify(-1, 0, True, 30) != ("expired", 0)
                or self.classify(-1, 1, False, 30) != ("untrusted", 1)
                or self.events("unreachable", "untrusted", True, True, False)
                != (STATUS | CERTIFICATE | ALERT | REMEMBER)):
            raise ValueError("Rust policy self-test failed.")

    def classify(self, start_us, end_us, trusted, warn_days):
        packed = self.class_fn(start_us, end_us, int(trusted), warn_days)
        days, code = divmod(packed, 8)
        if code not in range(1, 6):
            raise ValueError("Invalid native classification result.")
        return CODE_STATUS[code], days

    def events(self, previous, current, previous_cert, current_cert, equal):
        flags = self.event_fn(STATUS_CODES[previous], STATUS_CODES[current],
                              int(previous_cert), int(current_cert), int(equal))
        if flags & ~31:
            raise ValueError("Invalid native event result.")
        return flags

    def guarded(self, reference, native_call):
        # Serialize just the tiny policy decisions to disable on first mismatch
        # without racing another worker. No I/O inside this lock.
        with self.lock:
            if not self.active:
                return reference
            try:
                result = native_call()
                if result == reference:
                    return result
            except (ValueError, KeyError, TypeError, OverflowError):
                pass
            self.active = False
        # No endpoints, certificate data or input values in this diagnostic.
        LOG.warning("Rust policy preview disabled after parity check; using Python reference.")
        return reference
