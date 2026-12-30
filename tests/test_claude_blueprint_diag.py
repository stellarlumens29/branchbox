import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))
import claude_blueprint_diag as d

PASS_EV = {
    "node_versions": ["0.1.25"],
    "exec_true": [True] * 5,
    "whois": {"found": True, "machine": "m1"},
    "postgres_runs": [{"passed": True, "cleanup": True}] * 3,
    "ebpf": {"passed": True, "dry_run": False},
}

class BlueprintDiagTests(unittest.TestCase):
    def test_mixed_versions_stop(self):
        lines, go = d.diagnose({"node_versions": ["0.1.25", "0.1.27"]})
        self.assertFalse(go); self.assertIn("versions-mixed", lines[0])
    def test_unknown_versions_stop(self):
        self.assertEqual(d.classify_versions([])[0], "stop")
    def test_exec_needs_5_of_5(self):
        self.assertEqual(d.classify_exec([True]*4)[0], "fail")
        self.assertEqual(d.classify_exec([True]*5)[0], "pass")
    def test_whois_untested_when_init_unreachable(self):
        self.assertEqual(d.classify_whois("fail", {"found": True, "machine": "m"})[0], "untested")
    def test_postgres_needs_3_cleanup_passes(self):
        runs = [{"passed": True, "cleanup": True}] * 2
        self.assertEqual(d.classify_postgres(runs)[0], "fail")
    def test_postgres_ended_code_surfaced(self):
        v, detail = d.classify_postgres([{"passed": False, "cleanup": True, "ended_code": 137}])
        self.assertIn("ended=137", detail)
    def test_ebpf_dry_run_not_live(self):
        self.assertEqual(d.classify_ebpf({"passed": True, "dry_run": True})[0], "untested")
    def test_full_pass_go_staged_upgrade(self):
        lines, go = d.diagnose(PASS_EV)
        self.assertTrue(go); self.assertIn("upgrade=staged-after-pass", lines[-1])
        self.assertIn("blueprint_passed=true", lines[-1])
    def test_fail_alias_blueprint_passed_false(self):
        lines, go = d.diagnose({"node_versions": ["0.1.25"],
                                "exec_true": [False] * 5})
        self.assertFalse(go)
        self.assertIn("go=false blueprint_passed=false", lines[-1])

if __name__ == "__main__":
    unittest.main()
