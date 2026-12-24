"""Checkpoint/fork latency benchmark on a REAL virtax cluster.

Measures, with wall-clock timings around the real API calls:
  * checkpoint (point capture) of a running sandbox, per repeat
  * fork of N branches from one point for N = 1, 2, 4, 8, per repeat
    (total wall time and per-branch mean), branches discarded after
    each measurement so repeats start from the same point

Run on a cluster (e.g. virtax on a boxd machine):

    VIRTAX_API=<host> VIRTAX_API_KEY=<key> \
        PYTHONPATH=src python3 examples/benchmark_real.py --repeats 3

Prints one BENCHMARK JSON line with raw samples + min/mean/max.
No numbers are quoted anywhere until this has actually run there;
docs/BOXD_PROOF.md carries UNMEASURED placeholders until then.
All branches/sandbox are cleaned up.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

FORK_COUNTS = (1, 2, 4, 8)


def summarize(samples: list[float]) -> dict:
    """min/mean/max/n of timing samples. Pure; unit-tested."""
    if not samples:
        return {"n": 0, "min_s": None, "mean_s": None, "max_s": None}
    return {
        "n": len(samples),
        "min_s": round(min(samples), 3),
        "mean_s": round(statistics.fmean(samples), 3),
        "max_s": round(max(samples), 3),
    }


def run_benchmark(box=None, *, repeats=3,
                  image="docker.io/library/python:3.12-slim",
                  fork_counts=FORK_COUNTS) -> dict:
    from branchbox import Branchbox
    from virtax import connect

    own = box is None
    if own:
        box = Branchbox(connect(), default_ttl=900)
    sandbox = None
    checkpoint_samples: list[float] = []
    fork_samples: dict[int, list[float]] = {n: [] for n in fork_counts}
    ids: dict[str, str] = {}
    try:
        sandbox = box.sandbox(
            image, name="bench-sandbox", command=["python3"],
            args=["-c", "import time; time.sleep(86400)"],
            egress="off", cpus=1, memory=1024**3)
        ids["sandbox"] = sandbox.id
        point = None
        for i in range(repeats):
            started = time.monotonic()
            point = box.checkpoint(sandbox, name=f"bench-point-{i}")
            elapsed = time.monotonic() - started
            checkpoint_samples.append(elapsed)
            print(f"checkpoint repeat={i} {elapsed:.3f}s "
                  f"point={point.id}", flush=True)
        ids["point"] = point.id
        for count in fork_counts:
            for i in range(repeats):
                started = time.monotonic()
                branches = box.fork(point, count,
                                    prefix=f"bench-fork{count}",
                                    egress="off")
                elapsed = time.monotonic() - started
                fork_samples[count].append(elapsed)
                print(f"fork n={count} repeat={i} total={elapsed:.3f}s "
                      f"per-branch={elapsed / count:.3f}s", flush=True)
                for branch in branches:
                    box.discard(branch)
    finally:
        for branch in list(box.branches.values()):
            try:
                box.discard(branch)
            except Exception:
                pass
        if sandbox is not None:
            try:
                box.client.machine.stop(sandbox, force=True, wait=True)
            except Exception:
                pass
            try:
                box.client.machine.remove(sandbox, disks="boot")
            except Exception:
                pass
        if own:
            box.client.close()
    summary = {
        "repeats": repeats,
        "ids": ids,
        "checkpoint": {**summarize(checkpoint_samples),
                       "samples_s": [round(s, 3)
                                     for s in checkpoint_samples]},
        "fork": {
            str(count): {
                **summarize(samples),
                "per_branch_mean_s": (
                    round(statistics.fmean(samples) / count, 3)
                    if samples else None),
                "samples_s": [round(s, 3) for s in samples],
            }
            for count, samples in fork_samples.items()
        },
    }
    print("BENCHMARK " + json.dumps(summary), flush=True)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--image",
                        default="docker.io/library/python:3.12-slim")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be >= 1")
    print("REAL CLUSTER MODE: benchmark on VIRTAX_API", flush=True)
    run_benchmark(repeats=args.repeats, image=args.image)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
