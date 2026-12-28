#!/usr/bin/env python3
"""Run the Postgres fork live proof N times consecutively (default 3).

Exit 0 only when every run prints
``POSTGRES-FORK-RESULT passed=true ... cleanup=true``.
One short aggregate line always prints, even on failure:

  LIVE-REPEAT-RESULT runs=3 passed=3 cleanup=true gate_3x=true

This is the exact gate the live-evidence ledger
(branchbox.live_evidence) requires before awarding the
postgres_fork_3x_consecutive points -- a single pass is never
dressed as three.
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from branchbox.live_evidence import parse_short_line  # noqa: E402


def aggregate(lines, runs):
    pg = [parse_short_line(l) for l in lines
          if l.startswith("POSTGRES-FORK-RESULT")]
    passed = sum(1 for p in pg
                 if p.get("passed") == "true"
                 and p.get("cleanup") == "true")
    cleanup = bool(pg) and all(p.get("cleanup") == "true" for p in pg)
    gate = passed >= runs and len(pg) >= runs
    return passed, cleanup, gate


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    runs = 3
    cmd = [sys.executable,
           os.path.join(os.path.dirname(__file__),
                        "postgres_fork_live.py")]
    if argv[:1] == ["--runs"]:
        try:
            runs = int(argv[1])
        except (IndexError, ValueError):
            print("LIVE-REPEAT-RESULT runs=0 passed=0 "
                  "cleanup=false gate_3x=false reason=bad-runs")
            return 2
        argv = argv[2:]
    if argv[:1] == ["--"]:
        cmd = argv[1:]
    if runs < 1 or runs > 10 or not cmd:
        print("LIVE-REPEAT-RESULT runs=0 passed=0 "
              "cleanup=false gate_3x=false reason=bad-config")
        return 2
    lines = []
    for _ in range(runs):
        proc = subprocess.run(cmd, capture_output=True, text=True)
        for line in proc.stdout.splitlines():
            if line.startswith("POSTGRES-FORK-RESULT"):
                print(line, flush=True)
                lines.append(line)
        if proc.returncode != 0 and not any(
                l.startswith("POSTGRES-FORK-RESULT")
                for l in proc.stdout.splitlines()):
            lines.append("POSTGRES-FORK-RESULT passed=false "
                         "cleanup=false reason=no-result-line")
            print(lines[-1], flush=True)
    passed, cleanup, gate = aggregate(lines, runs)
    print(f"LIVE-REPEAT-RESULT runs={runs} passed={passed} "
          f"cleanup={'true' if cleanup else 'false'} "
          f"gate_3x={'true' if gate else 'false'}")
    return 0 if gate else 1


if __name__ == "__main__":
    raise SystemExit(main())
