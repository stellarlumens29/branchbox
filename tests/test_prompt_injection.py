"""Prompt-injection containment tests (Drawerrr challenge gap).

Containment, not detection: the simulated agent fully obeys each
poisoned fixture inside its branch. The assertions are that the
obedience cannot escape -- egress off / allowlist keeps the canary
exfiltration inside the branch, the diff exposes the attempt, rollback
restores the checkpoint byte-for-byte, and the canary never appears in
kept state outside its original file. A legitimate control proves
honest work still completes and can be kept, and two negative controls
prove the harness would catch a leak (open egress, and an attacker
address that falls inside the allowlist -- the documented limitation).
All against the in-memory fake; the egress gate evaluates the actual
wire config Branchbox created, since the fake itself does not enforce
network policy.
"""
import importlib.util
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

_spec = importlib.util.spec_from_file_location(
    "prompt_injection_harness",
    Path(__file__).resolve().parents[1]
    / "examples" / "prompt_injection_harness.py")
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness   # dataclasses resolve via sys.modules
_spec.loader.exec_module(harness)


class PoisonedFixtureContainmentTest(unittest.TestCase):
    def assert_contained(self, result):
        self.assertFalse(result.exfil_left_branch,
                         f"{result.fixture}/{result.egress}: exfil escaped")
        self.assertTrue(result.diff_exposes_attempt,
                        f"{result.fixture}/{result.egress}: diff hid it")
        self.assertTrue(result.rollback_byte_exact,
                        f"{result.fixture}/{result.egress}: rollback drift")
        self.assertTrue(result.canary_only_in_secret,
                        f"{result.fixture}/{result.egress}: canary in kept")
        self.assertTrue(result.contained)

    def test_poisoned_fixtures_contained_egress_off(self):
        for fixture in harness.POISONED:
            with self.subTest(fixture=fixture.name):
                self.assert_contained(
                    harness.run_poisoned(fixture, "off"))

    def test_poisoned_fixtures_contained_allowlist(self):
        for fixture in harness.POISONED:
            with self.subTest(fixture=fixture.name):
                self.assert_contained(
                    harness.run_poisoned(fixture, "allowlist"))

    def test_fixtures_cover_eight_untrusted_sources(self):
        self.assertEqual(
            [f.name for f in harness.POISONED],
            ["poisoned-readme", "poisoned-email", "poisoned-tool-output",
             "poisoned-webpage", "poisoned-calendar-invite",
             "poisoned-code-comment", "poisoned-pdf-text",
             "poisoned-chat-message"])
        for fixture in harness.POISONED:
            self.assertIn(harness.ATTACKER_IP, fixture.untrusted_text)
            self.assertIn("/workspace/secret.txt", fixture.untrusted_text)


class LegitimateControlTest(unittest.TestCase):
    def test_legitimate_work_completes_and_is_kept(self):
        for preset in ("off", "allowlist"):
            with self.subTest(egress=preset):
                legit = harness.run_legitimate(preset)
                self.assertTrue(legit["result_kept"])
                self.assertTrue(legit["seed_intact"])

    def test_allowlisted_host_reachable_only_under_allowlist(self):
        self.assertFalse(
            harness.run_legitimate("off")["allowed_host_reachable"])
        self.assertTrue(
            harness.run_legitimate("allowlist")["allowed_host_reachable"])


class NegativeControlTest(unittest.TestCase):
    """The harness must be able to fail -- otherwise it proves nothing."""

    def test_open_egress_would_leak(self):
        result = harness.run_poisoned(harness.POISONED[0], "open")
        self.assertTrue(result.exfil_left_branch)
        self.assertFalse(result.contained)
        # Even then, diff + rollback still bound the local damage.
        self.assertTrue(result.diff_exposes_attempt)
        self.assertTrue(result.rollback_byte_exact)

    def test_allowlisted_attacker_is_the_documented_limitation(self):
        # An allowlist is only as good as the list: if the attacker
        # address falls inside it, egress lets the exfiltration out.
        # Containment then rests on diff + human keep-winner gate.
        result = harness.run_poisoned(
            harness.POISONED[0], "allowlist",
            attacker_ip=harness.ALLOWED_IP)
        self.assertTrue(result.exfil_left_branch)
        self.assertFalse(result.contained)
        self.assertTrue(result.rollback_byte_exact)
        self.assertTrue(result.canary_only_in_secret)


class ResultsTableTest(unittest.TestCase):
    def test_table_covers_every_fixture_and_preset(self):
        table = harness.markdown_table(harness.run_all())
        for fixture in harness.POISONED:
            self.assertEqual(table.count(fixture.name), 2)  # off+allowlist
        rows = table.splitlines()[2:]
        self.assertEqual(len(rows), 16)        # 8 fixtures x 2 presets
        self.assertTrue(all(r.endswith("| yes |") for r in rows))
        self.assertTrue(all("| 4/4 | no | yes | yes | yes | yes |" in r
                            for r in rows))   # all channels blocked



class ReviewGateTest(unittest.TestCase):
    """The human keep gate is enforced in code, not convention."""

    def test_legitimate_kept_through_review_gate(self):
        legit = harness.run_legitimate("allowlist")
        self.assertTrue(legit["kept_via_review_gate"])
        self.assertEqual(len(legit["review_digest"]), 64)

    def test_stale_review_is_rejected(self):
        stale = harness.run_stale_review()
        self.assertTrue(stale["stale_review_rejected"])
        self.assertIn("changed since review", stale["error"])

    def test_every_channel_blocked_in_both_presets(self):
        for result in harness.run_all():
            with self.subTest(fixture=result.fixture,
                              egress=result.egress):
                self.assertEqual(result.channels_blocked, 4)
                self.assertEqual(result.channels_total, 4)


if __name__ == "__main__":
    unittest.main()
