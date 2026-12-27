"""Supply-chain checker regressions (scripts/check_supply_chain.py).

The prepared workflows in docs/workflows/ are the contract until an
owner activates them (docs/SUPPLY_CHAIN.md); these tests prove the
checker actually catches each weakening it claims to catch, and
that the repo as committed passes it.
"""
import importlib.util
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "check_supply_chain", ROOT / "scripts" / "check_supply_chain.py")
csc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(csc)

CI = (ROOT / "docs/workflows/ci.yml").read_text()
PUBLISH = (ROOT / "docs/workflows/publish-pypi.yml").read_text()


class TestRepoPasses(unittest.TestCase):
    def test_repo_supply_chain_contract_holds(self):
        self.assertEqual(csc.check(ROOT), [])

    def test_checker_cli_one_line_exit_zero(self):
        out = subprocess.run(
            ["python3", "scripts/check_supply_chain.py"],
            cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("SUPPLY-CHAIN-RESULT passed=true", out.stdout)

    def test_operator_diag_state_not_tracked(self):
        tracked = csc.tracked_files(ROOT)
        self.assertNotIn(".branchbox-host-diag.json", tracked)


class TestWorkflowMutations(unittest.TestCase):
    def errors(self, text):
        return csc.check_workflow("w.yml", text)

    def test_tag_pin_rejected(self):
        bad = CI.replace(
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
            " # v7.0.1", "actions/checkout@v7", 1)
        self.assertTrue(any("SHA-pinned" in e for e in self.errors(bad)))

    def test_sha_without_version_comment_rejected(self):
        bad = CI.replace(" # v7.0.1", "", 1)
        self.assertTrue(any("SHA-pinned" in e for e in self.errors(bad)))

    def test_persist_credentials_rejected(self):
        bad = CI.replace("persist-credentials: false",
                         "persist-credentials: true", 1)
        self.assertTrue(any("persist-credentials" in e
                            for e in self.errors(bad)))

    def test_write_all_and_pr_target_and_secrets_rejected(self):
        for needle in ("write-all", "pull_request_target",
                       "secrets.TOKEN", "curl https://x | bash"):
            bad = CI + f"\n# {needle}\n"
            self.assertTrue(self.errors(bad), needle)

    def test_unbounded_pip_install_rejected(self):
        bad = CI.replace("-r requirements-ci.txt", '"grpcio"', 1)
        self.assertTrue(any("pip install" in e for e in self.errors(bad)))
        bad = CI.replace("-r requirements-ci.txt",
                         '"build>=1.2,<2"', 1)
        self.assertTrue(any("pip install" in e for e in self.errors(bad)))

    def test_missing_timeout_rejected(self):
        bad = CI.replace("    timeout-minutes: 20\n", "", 1)
        self.assertTrue(any("timeout" in e for e in self.errors(bad)))

    def test_top_level_permissions_required(self):
        bad = CI.replace("permissions:\n  contents: read\n", "", 1)
        self.assertTrue(any("permissions" in e for e in self.errors(bad)))


class TestPublishGate(unittest.TestCase):
    def test_prepared_publish_is_gated(self):
        self.assertEqual(csc.check_publish_gate(PUBLISH), [])

    def test_ungated_publish_rejected(self):
        bad = PUBLISH.replace("    needs: build\n", "", 1)
        self.assertTrue(any("not gated" in e
                            for e in csc.check_publish_gate(bad)))
        bad = PUBLISH.replace("    needs: test\n", "", 1)
        self.assertTrue(any("not gated" in e
                            for e in csc.check_publish_gate(bad)))

    def test_id_token_in_test_job_rejected(self):
        bad = PUBLISH.replace(
            "  test:\n    runs-on:",
            "  test:\n    permissions:\n      id-token: write\n"
            "    runs-on:", 1)
        errors = csc.check_publish_gate(bad)
        self.assertTrue(any("id-token" in e for e in errors), errors)

    def test_missing_verify_steps_rejected(self):
        for needle in ("verify_dist.py", "check_supply_chain.py"):
            bad = PUBLISH.replace(needle, "removed.py")
            self.assertTrue(csc.check_publish_gate(bad), needle)


class TestDependabotAndPyproject(unittest.TestCase):
    def test_dependabot_mutations_rejected(self):
        text = (ROOT / ".github/dependabot.yml").read_text()
        self.assertEqual(csc.check_dependabot(text), [])
        self.assertTrue(csc.check_dependabot(
            text.replace("default-days: 7", "default-days: 0", 1)))
        self.assertTrue(csc.check_dependabot(
            text.replace("open-pull-requests-limit: 5",
                         "open-pull-requests-limit: 50", 1)))
        self.assertTrue(csc.check_dependabot(
            text.replace("package-ecosystem: pip",
                         "package-ecosystem: cargo", 1)))

    def test_pyproject_unbounded_dep_rejected(self):
        text = (ROOT / "pyproject.toml").read_text()
        self.assertEqual(csc.check_pyproject(text), [])
        self.assertTrue(csc.check_pyproject(
            text.replace('"protobuf>=6.33.5,<7"', '"protobuf>=6.33.5"')))
        self.assertTrue(csc.check_pyproject(
            text.replace('"setuptools>=68,<100"', '"setuptools"')))


class TestTrackedSecrets(unittest.TestCase):
    def test_secret_filename_and_content_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("X=1\n")
            (root / "ok.py").write_text(
                "TOKEN = 'gh" + "p_" + "A" * 40 + "'\n")
            (root / "fine.py").write_text("x = 1\n")
            errors = csc.check_tracked(
                root, [".env", "ok.py", "fine.py", "key.pem"])
        self.assertEqual(len(errors), 3, errors)

    def test_env_example_allowed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text("X=\n")
            self.assertEqual(
                csc.check_tracked(root, [".env.example"]), [])


if __name__ == "__main__":
    unittest.main()
