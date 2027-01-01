import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from branchbox.live_evidence import parse_short_line, score_live_evidence

ROOT = os.path.join(os.path.dirname(__file__), "..")
PG = "POSTGRES-FORK-RESULT passed=true failed=none lsn=0/1538970 cleanup=true"
BASE = [
    'EGRESS-PROOF {"passed": true, "positive_control": true}',
    "EBPF-LOAD-RESULT passed=true dry_run=false failed=none cleanup=true",
    "BENCHMARK-RESULT checkpoint_mean_s=0.112 fork_mean_s=0.134",
    "BRANCHBOX-PROOF-RESULT passed=false failed=host_probe "
    "guest_stage=serving host_stage=serving cleanup=true",
]


class TestLiveEvidenceGate(unittest.TestCase):
    def test_parse(self):
        d = parse_short_line(PG)
        self.assertEqual(d["passed"], "true")
        self.assertEqual(d["_prefix"], "POSTGRES-FORK-RESULT")

    def test_current_evidence_below_90(self):
        r = score_live_evidence(BASE + [PG])
        self.assertFalse(r["gate_90"])
        self.assertEqual(r["postgres_streak"], 1)
        self.assertIn("host_probe_live", r["gaps"])

    def test_90_requires_host_and_3x(self):
        host = ("BRANCHBOX-PROOF-RESULT passed=true failed=none "
                "guest_echo=true host_probe=true cleanup=true")
        pg3 = [PG.replace('lsn=0/1538970', f'lsn=0/153897{i}') for i in range(3)]
        r = score_live_evidence(BASE + [host] + pg3)
        self.assertTrue(r["gate_90"], r)
        self.assertGreaterEqual(r["score"], 90)

    def test_broken_streak_no_3x_points(self):
        bad = "POSTGRES-FORK-RESULT passed=false cleanup=true"
        r = score_live_evidence(BASE + [PG, PG.replace('lsn=0/1538970','lsn=0/1538971'), bad, PG.replace('lsn=0/1538970','lsn=0/1538972')])
        self.assertEqual(
            r["breakdown"]["postgres_fork_3x_consecutive"], 0)

    def test_cleanup_failure_blocks_points(self):
        r = score_live_evidence(
            BASE + ["POSTGRES-FORK-RESULT passed=true cleanup=false"])
        self.assertEqual(r["breakdown"]["cleanup_everywhere"], 0)
        self.assertEqual(r["breakdown"]["postgres_fork_1x"], 0)

    def test_repeat_aggregate_gate(self):
        fake = ("import sys; print('POSTGRES-FORK-RESULT "
                "passed=true cleanup=true')")
        proc = subprocess.run(
            [sys.executable,
             os.path.join(ROOT, "examples/postgres_fork_repeat.py"),
             "--runs", "3", "--", sys.executable, "-c", fake],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("gate_3x=true", proc.stdout)

    def test_repeat_failure_exit_1(self):
        fake = ("import sys; print('POSTGRES-FORK-RESULT "
                "passed=false cleanup=true'); sys.exit(1)")
        proc = subprocess.run(
            [sys.executable,
             os.path.join(ROOT, "examples/postgres_fork_repeat.py"),
             "--runs", "3", "--", sys.executable, "-c", fake],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("gate_3x=false", proc.stdout)


if __name__ == "__main__":
    unittest.main()
