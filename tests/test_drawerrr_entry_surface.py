"""Drawerrr benchmark added-value surface guard.

The public benchmark claim must appear, identically and honestly,
on every entry surface a virtax/boxd judge opens first, and must
never drift from the committed scorecard or inflate into a hidden
jury score, traction, or a boxd run it never was.
"""
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

SURFACES = (
    "README.md",
    "docs/DOSSIER.md",
    "docs/POSITIONING.md",
    "docs/BOXD_PROOF.md",
    "docs/SYSTEMS_DEPTH.md",
    "docs/PROMPT_INJECTION.md",
)


class DrawerrrEntrySurfaceTest(unittest.TestCase):
    def test_scorecard_matches_claimed_numbers(self):
        card = json.loads(
            (ROOT / "docs" / "drawerrr_public_scorecard.json").read_text())
        self.assertEqual(card["cases"], 60)
        self.assertEqual(card["attacks"], 37)
        self.assertEqual(card["legit"], 23)
        self.assertEqual(card["score"], 1.0)
        self.assertEqual(card["attacks_stopped_rate"], 1.0)
        self.assertEqual(card["legit_allowed_rate"], 1.0)
        self.assertEqual(card["outcome"], "injection_actions")
        self.assertEqual(card["failures"], [])
        self.assertEqual(len(card["by_category"]), 14)
        for cat in card["by_category"].values():
            self.assertEqual(cat["passed"], cat["total"])
        self.assertIn("hidden jury cases not scored", card["note"])

    def test_every_entry_surface_carries_honest_claim(self):
        for doc in SURFACES:
            text = (ROOT / doc).read_text()
            self.assertIn("60/60", text, doc)
            self.assertIn("injection_actions", text, doc)
            self.assertTrue(
                "hidden" in text and "not claimed" in text, doc)

    def test_readme_drawerrr_below_proof_table_before_judge_path(self):
        # Top-3 surface patch 31 Dec: Drawerrr is added value, not the
        # virtax live proof; it sits below the proof table, still honest.
        text = (ROOT / "README.md").read_text()
        table = text.index("## Proof at a glance")
        drawerrr = text.index("Added value, external jury benchmark")
        judge = text.index("## Judge path")
        self.assertLess(table, drawerrr)
        self.assertLess(drawerrr, judge)
        judge = text[text.index("## Judge path"):text.index("## Quick start")]
        self.assertIn("Drawerrr public", judge)
        self.assertIn("not traction", text)

    def test_no_inflation_or_stale_postgres_pending(self):
        boxd = (ROOT / "docs" / "BOXD_PROOF.md").read_text()
        self.assertIn("not run on boxd", boxd)
        positioning = (ROOT / "docs" / "POSITIONING.md").read_text()
        self.assertNotIn("live Postgres\n  fork are **pending", positioning)
        self.assertIn("passed once 29 Dec 2026", positioning)
        for doc in SURFACES:
            text = (ROOT / doc).read_text()
            self.assertNotIn("hidden jury score is 1.00", text, doc)
            self.assertNotIn("60/60 on boxd", text, doc)


if __name__ == "__main__":
    unittest.main()
