"""Agent attempts demo: one checkpoint, three attempts, human gate.

Default runs on the in-memory fake (labelled, NOT a cluster) so anyone
can try the story in seconds:

    PYTHONPATH=src python3 examples/agent_attempts.py

Against a real cluster (VIRTAX_API / VIRTAX_API_KEY set):

    PYTHONPATH=src python3 examples/agent_attempts.py --real

Story: seed a task, checkpoint + pin the point, fork three egress-off
attempts, let each write a different fix, diff them, hold the best
candidate hibernated while a human decides, keep it through the
digest-bound approval gate, then nested-fork the winner for a follow-up.
Everything created is discarded at the end unless --keep is passed.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from branchbox import Branchbox  # noqa: E402
from virtax import connect  # noqa: E402

ROOT = "/workspace"
FIXES = ["fix-a: retry with backoff\n", "fix-b: cache the lookup\n",
         "fix-c: rewrite the parser\n"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--real", action="store_true",
                        help="talk to VIRTAX_API instead of the fake")
    parser.add_argument("--keep", action="store_true",
                        help="leave the winning branch running")
    args = parser.parse_args()

    if args.real:
        print("REAL CLUSTER MODE: talking to VIRTAX_API")
        client = connect(timeout=120)
    else:
        from virtax.testing import InMemoryControl
        print("FAKE MODE: in-memory fake control plane, NOT a cluster")
        client = connect(transport=InMemoryControl())

    box = Branchbox(client, default_ttl=900)
    sandbox = box.sandbox("docker.io/library/python:3.12-slim",
                          command=["sleep", "infinity"], egress="off")
    fs = client.machine.fs
    try:
        fs.mkdir(sandbox, ROOT)
        fs.write(sandbox, f"{ROOT}/task.txt",
                 "fix the bug, keep the tests green\n")
        point = box.checkpoint(sandbox, name="before-risky-change")
        print(f"checkpoint {point.id} (marker-verified forks)")

        attempts = box.fork(point, 3, egress="off", pin_point=True)
        for branch, fix in zip(attempts, FIXES):
            fs.write(branch.machine, f"{ROOT}/attempt.txt", fix)
            result = box.run(branch, ["python3", "-c",
                                      f"print(open('{ROOT}/attempt.txt')"
                                      ".read().strip())"])
            print(f"{branch.name} verified={branch.verified} "
                  f"out={result.text.strip()!r}")

        diff = box.diff(attempts[0], attempts[1], root=ROOT)
        print(diff.summary(), "changed:", diff.changed)

        review = box.hold_for_review(attempts[0], attempts[1], root=ROOT)
        print(f"review digest={review.digest[:16]}... "
              f"{attempts[1].name} hibernated while a human decides "
              f"(state={attempts[1].state})")
        winner = box.keep_approved(attempts[1], review,
                                   approved_by="demo-operator")
        print(f"winner {winner.name} kept; remaining={sorted(box.branches)}")

        subs = box.fork_branch(winner, 2)
        print("nested forks:", [(s.name, s.parent, s.verified) for s in subs])
        print("meter:", json.dumps(box.meter_summary()["branches"],
                                    indent=2))
        for sub in subs:
            box.discard(sub)
        if not args.keep:
            box.discard(winner)
            print("cleaned up (pass --keep to leave the winner running)")
        return 0
    finally:
        try:
            client.machine.stop(sandbox, force=True, wait=True)
            client.machine.remove(sandbox, disks="boot")
        except Exception:
            pass
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
