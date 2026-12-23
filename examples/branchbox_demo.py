"""Branchbox end-to-end: checkpoint, fork 3 attempts with different egress
presets, run them, diff filesystems, keep the winner, roll back.

Default is --fake (in-memory fake control plane, NOT a virtax cluster).
Pass --real to run against a cluster via VIRTAX_API / VIRTAX_API_KEY.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from branchbox import Branchbox
from virtax import connect

ROOT = "/tmp/branchbox-demo"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--real", action="store_true",
                        help="real cluster via VIRTAX_API (default: fake)")
    args = parser.parse_args()

    if args.real:
        print("REAL CLUSTER MODE: talking to VIRTAX_API")
        client = connect()
    else:
        from virtax.testing import InMemoryControl
        print("FAKE MODE: in-memory fake control plane, NOT a virtax cluster")
        client = connect(transport=InMemoryControl())

    box = Branchbox(client, default_ttl=900)
    sandbox = box.sandbox("docker.io/library/python:3.12-slim",
                          command=["python3"],
                          args=["-c", "import time; time.sleep(86400)"],
                          egress="off",
                          cpus=1, memory=1024**3)
    print(f"sandbox {sandbox.id} phase={sandbox.phase}")
    # A freshly created machine can take a moment to be visible to the
    # guest filesystem service; retry briefly instead of failing the demo.
    import time
    for attempt in range(60):
        try:
            try:
                client.machine.fs.mkdir(sandbox, ROOT)
            except Exception:
                pass
            client.machine.fs.write(sandbox, f"{ROOT}/task.txt",
                                    "fix the bug, keep the tests green\n")
            break
        except Exception as e:
            print(f"fs not ready yet ({attempt}): {e}")
            if attempt % 10 == 9:
                try:
                    got = client.machine.get(sandbox)
                    print(f"machine get phase={got.phase} raw={got.raw}")
                except Exception as ge:
                    print(f"machine get failed: {ge}")
            if attempt == 59:
                raise
            time.sleep(2)
    point = box.checkpoint(sandbox, name="before-risky-change")
    print(f"sandbox {sandbox.id} checkpoint {point.id}")

    branches = box.fork(point, 3,
                        egresses=["off", "allowlist", "open"],
                        allow=["203.0.113.0/24"])   # example range
    for branch in branches:
        client.machine.fs.write(branch.machine, f"{ROOT}/attempt.txt",
                                f"attempt by {branch.name} "
                                f"(egress={branch.egress})\n")
    results = box.run_all(
        branches,
        [["python3", "-c", f"print('attempt {i} done')"] for i in range(3)],
        parallel=True)
    for branch, result in zip(branches, results):
        print(f"{branch.name} egress={branch.egress} code={result.code} "
              f"out={result.text.strip()!r}")

    diff = box.diff(branches[0], branches[1], root=ROOT)
    print(diff.summary(), "changed:", diff.changed)
    print("meter", json.dumps(box.meter_summary()))

    winner = box.keep_winner(branches[0])
    print(f"winner {winner.name} kept, ttl cleared, "
          f"remaining={sorted(box.branches)}")
    rolled = box.rollback(point, replace=winner)
    print(f"rollback {rolled.name} {rolled.machine.id} "
          f"phase={rolled.machine.phase}")
    if args.real:
        # Same run, real cluster: prompt-injection containment subset
        # (4 fixtures x off/allowlist) with real socket probes inside
        # the branches + fork/checkpoint timings. See
        # examples/prompt_injection_real.py.
        from prompt_injection_real import run_real_matrix
        summary = run_real_matrix(box)
        if not summary["all_contained"]:
            client.close()
            return 1
    client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
