"""Measure synthetic endpoint validation only, not TLS/network throughput."""
import gc
import ipaddress
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import cybwatch
from native_policy import NativePolicy

REPEATS = 7
ROUNDS = 40


def benchmark(operation, backend):
    cybwatch.RUST_POLICY = backend
    operation() # warmup
    samples=[]
    for _ in range(REPEATS):
        gc.collect()
        started=time.perf_counter_ns()
        for _ in range(ROUNDS):
            operation()
        samples.append((time.perf_counter_ns()-started)/ROUNDS/1_000_000)
    return {"median_ms_per_100_targets":round(statistics.median(samples),6),
            "samples_ms_per_100_targets":[round(t,6) for t in samples]}


def main():
    native=NativePolicy()
    # 100 unique configured endpoints: DNS, IPv4, IPv6, scoped IPv6.
    workload=[]
    for i in range(25):
        workload.extend([(f"Host-{i}.Example.TEST.",443),
                         (f"192.0.2.{i+1}",8443),
                         (str(ipaddress.IPv6Address(0x20010db8000000000000000000000000+i+1)),443),
                         (f"FE80::{i+1:x}%Local_IF",443)])
    expected=[cybwatch.normalize_reference(*v) for v in workload]
    assert [native.normalize_ascii(*v) for v in workload]==expected
    config={"format":"cybwatch-targets","schema_version":1,"demo":False,"targets":[
        {"host":h,"port":p,"label":"","warn_days":30,"paused":False} for h,p in workload]}
    cybwatch.RUST_POLICY=None
    baseline=cybwatch.validate_config(config)
    cybwatch.RUST_POLICY=native
    assert cybwatch.validate_config(config)==baseline
    try:
        # Measure complete target normalization, including Python FFI adaptation
        # and reference comparison in the actual opt-in path.
        modes={
            "python_default":benchmark(lambda:[cybwatch.normalize(*v) for v in workload],None),
            "rust_direct_ffi":benchmark(lambda:[native.normalize_ascii(*v) for v in workload],None),
            "rust_guarded":benchmark(lambda:[cybwatch.normalize(*v) for v in workload],native),
        }
        cfg={
            "python_default":benchmark(lambda:cybwatch.validate_config(config),None),
            "rust_guarded":benchmark(lambda:cybwatch.validate_config(config),native),
        }
        assert native.active, "Native parity fallback occurred during benchmark"
        doc={"scope":"Synthetic 100-endpoint normalization / full config validation, no sockets, DNS, disk I/O, TLS or real targets.",
             "source_commit":os.environ.get("GITHUB_SHA"),"run_id":os.environ.get("GITHUB_RUN_ID"),
             "python":platform.python_version(),"rustc":subprocess.check_output(["rustc","--version"],text=True).strip(),
             "platform":platform.platform(),"machine":platform.machine(),"logical_cpus":os.cpu_count(),
             "runner_image":os.environ.get("ImageVersion"),"mapped_ipv6_spelling":str(ipaddress.IPv6Address("::ffff:c000:201")),
             "repeats":REPEATS,"rounds_per_repeat":ROUNDS,
             "endpoint_mix":{"dns":25,"ipv4":25,"ipv6":25,"scoped_ipv6":25},
             "normalization":modes,"full_config_validation":cfg}
        path=Path("BENCHMARK-RUST-POLICY.json")
        with path.open("x",encoding="utf-8") as f:
            json.dump(doc,f,indent=2,sort_keys=True)
            f.write("\n")
        print(json.dumps(doc,sort_keys=True))
    finally:
        cybwatch.RUST_POLICY=None


if __name__=="__main__":
    main()
