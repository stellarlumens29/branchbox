#!/usr/bin/env python3
"""One-command clean-clone check: no cluster, network, or credentials.

Run from a fresh clone (Python 3.10+, no pip install, no
grpcio/protobuf needed for this offline check):
    python3 examples/clean_clone_check.py

It verifies the offline doctor, the egress policy equivalence proof,
and the labelled-fake async Postgres quickstart, then prints one
short result line. This is a smoke check, not live-cluster proof.
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main() -> int:
    from branchbox.doctor import run_doctor

    report = run_doctor()
    if not report.get("ok", report.get("passed", False)):
        print("CLEAN-CLONE-CHECK passed=false leg=doctor")
        return 1
    for script in ("policy_proof.py", "quickstart_async_postgres.py"):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "examples" / script)],
            cwd=ROOT, capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            print(f"CLEAN-CLONE-CHECK passed=false leg={script} "
                  f"exit={proc.returncode}")
            for label, text in (("stdout", proc.stdout),
                                ("stderr", proc.stderr)):
                tail = text.strip().splitlines()[-20:]
                if tail:
                    print(f"--- {script} {label} (last {len(tail)} lines) ---")
                    print("\n".join(tail))
            return 1
    print("CLEAN-CLONE-CHECK passed=true legs=doctor,policy,quickstart-fake "
          "cluster=none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
