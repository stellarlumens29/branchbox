"""Pure-helper tests for the real-cluster proof/benchmark examples.

The examples themselves need a live virtax cluster; their verdict and
statistics helpers are pure and tested here so a measured run's
pass/fail logic is already verified before it ever runs for real.
"""
import importlib.util
import unittest
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, EXAMPLES / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


egress = _load("egress_proof_real")
bench = _load("benchmark_real")


class EgressEvaluateTests(unittest.TestCase):
    def test_expected_matrix_shape(self):
        matrix = egress.expected_matrix()
        self.assertEqual(set(matrix), {"off", "allowlist", "open"})
        for row in matrix.values():
            self.assertEqual(set(row), set(egress.CHANNELS))
        self.assertTrue(all(matrix["open"].values()))
        self.assertFalse(any(matrix["off"].values()))
        self.assertEqual(
            [c for c, ok in matrix["allowlist"].items() if ok],
            ["https-allowed"])

    def test_perfect_differential_passes(self):
        verdict = egress.evaluate(egress.expected_matrix())
        self.assertTrue(verdict["passed"])
        self.assertTrue(verdict["positive_control"])
        self.assertEqual(verdict["mismatches"], [])

    def test_no_nat_cluster_fails_positive_control(self):
        # CI-runner shape: open reaches nothing, so blocked off/allowlist
        # probes must NOT be reported as a proof.
        results = {p: {c: False for c in egress.CHANNELS}
                   for p in egress.PRESETS}
        verdict = egress.evaluate(results)
        self.assertFalse(verdict["passed"])
        self.assertFalse(verdict["positive_control"])
        self.assertTrue(any(m["preset"] == "open"
                            for m in verdict["mismatches"]))

    def test_allowlist_leak_fails(self):
        results = egress.expected_matrix()
        results["allowlist"]["dns-udp-public"] = True
        verdict = egress.evaluate(results)
        self.assertFalse(verdict["passed"])
        self.assertTrue(verdict["positive_control"])
        self.assertEqual(verdict["mismatches"],
                         [{"preset": "allowlist",
                           "channel": "dns-udp-public",
                           "expected": False, "got": True}])

    def test_missing_preset_fails_closed(self):
        verdict = egress.evaluate({"open": {c: True
                                            for c in egress.CHANNELS}})
        self.assertFalse(verdict["passed"])
        self.assertTrue(verdict["positive_control"])


class BenchmarkSummarizeTests(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(bench.summarize([]),
                         {"n": 0, "min_s": None, "mean_s": None,
                          "max_s": None})

    def test_stats(self):
        stats = bench.summarize([0.2, 0.4, 0.6])
        self.assertEqual(stats, {"n": 3, "min_s": 0.2,
                                 "mean_s": 0.4, "max_s": 0.6})

    def test_fork_counts(self):
        self.assertEqual(bench.FORK_COUNTS, (1, 2, 4, 8))


if __name__ == "__main__":
    unittest.main()
