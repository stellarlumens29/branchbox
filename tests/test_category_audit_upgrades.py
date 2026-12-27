"""Category-audit upgrades: prepared push/PR CI contract (pending
workflow-scope activation, disclosed -- the changelog once claimed
active CI before the workflow existed on the remote, and these
tests once asserted unpushed local workflow state, which made a
fresh clone red), security/contributing policy, dashboard
verb/header hardening, doc-count honesty, version agreement, and
live-workflow defaults naming a proven virtax release."""
import http.client
import pathlib
import re
import sys
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import branchbox
import virtax
from branchbox import Branchbox
from branchbox.server import make_server
from virtax import connect
from virtax.testing import InMemoryControl


class CiWorkflowTest(unittest.TestCase):
    def test_ci_runs_on_push_and_pr_across_supported_pythons(self):
        # The prepared workflow lives in docs/workflows/ until an
        # owner credential with workflow scope activates it; the
        # pending state must stay disclosed, never claimed active.
        pending = (ROOT / "docs" / "workflows" / "README.md").read_text()
        self.assertIn("NOT active yet", pending)
        self.assertIn("workflow", pending)
        ci = (ROOT / "docs" / "workflows" / "ci.yml").read_text()
        local = ROOT / ".github" / "workflows" / "ci.yml"
        if local.exists():
            # docs/workflows/ is the source of truth and may be
            # AHEAD of the local copy (checker/verify steps added
            # there first; local workflow files cannot be pushed
            # without workflow scope). What must never happen is
            # local-only intent missing from the prepared copy.
            missing = [ln for ln in local.read_text().splitlines()
                       if ln.strip() and ln not in ci.splitlines()]
            self.assertEqual(missing, [])
        self.assertIn("pull_request:", ci)
        self.assertIn("branches: [main]", ci)
        for version in ("3.10", "3.11", "3.12", "3.13"):
            self.assertIn(f'"{version}"', ci)
        self.assertIn("permissions:\n  contents: read", ci)
        self.assertIn("persist-credentials: false", ci)
        self.assertIn("python -m unittest discover -s tests", ci)
        # Build job pins the wheel contents contract.
        self.assertIn("virtax/descriptor.bin", ci)
        self.assertIn("branchbox/py.typed", ci)

    def test_live_workflows_default_to_proven_release(self):
        # Defaults on the remote still name 0.1.16 (proven on the
        # free-runner cluster); the bump to the re-verified 0.1.21
        # is prepared locally and pending workflow scope, disclosed
        # in docs/workflows/README.md. What must never happen is a
        # default naming an unproven release (0.1.22/0.1.23 are
        # irreversible cluster upgrades, never a silent default).
        pending = (ROOT / "docs" / "workflows" / "README.md").read_text()
        self.assertIn("0.1.16", pending)
        self.assertIn("0.1.21", pending)
        for path in (ROOT / ".github" / "workflows").glob("*.yml"):
            for default in re.findall(
                    r'default: "(0\.\d+\.\d+)"', path.read_text()):
                self.assertIn(default, ("0.1.16", "0.1.21"),
                              f"{path.name}: unproven default {default}")

    def test_dependabot_bounded_and_grouped(self):
        text = (ROOT / ".github" / "dependabot.yml").read_text()
        self.assertEqual(text.count("open-pull-requests-limit:"), 2)
        self.assertIn("github-actions", text)
        self.assertIn("package-ecosystem: pip", text)


class PolicyDocsTest(unittest.TestCase):
    def test_security_and_contributing_present_and_honest(self):
        security = (ROOT / "SECURITY.md").read_text()
        self.assertIn("Security Advisories", security)
        self.assertIn("fail-closed", security)
        contributing = (ROOT / "CONTRIBUTING.md").read_text()
        self.assertIn("unittest discover", contributing)
        self.assertIn("not-yet-proven", contributing)


class VersionAgreementTest(unittest.TestCase):
    def test_package_versions_agree(self):
        pyproject = (ROOT / "pyproject.toml").read_text()
        version = re.search(r'^version = "([^"]+)"', pyproject, re.M)
        self.assertIsNotNone(version)
        self.assertEqual(branchbox.__version__, version.group(1))
        self.assertEqual(virtax.__version__, version.group(1))
        self.assertIn("Typing :: Typed", pyproject)


class DocCountHonestyTest(unittest.TestCase):
    def test_readme_and_testing_counts_match_suite(self):
        loader = unittest.TestLoader()
        suite = loader.discover(str(ROOT / "tests"))
        total = suite.countTestCases()
        for doc in ("README.md", "docs/TESTING.md", "docs/DOSSIER.md"):
            text = (ROOT / doc).read_text()
            self.assertIn(f"{total} tests", text.replace("unit tests",
                                                          "tests"), doc)
        # No stale count survives anywhere in the docs.
        for path in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]:
            for stale in re.findall(r"\b(\d{3}) (?:unit )?tests\b",
                                    path.read_text()):
                self.assertEqual(int(stale), total,
                                 f"{path.name}: stale count {stale}")


class DashboardVerbHardeningTest(unittest.TestCase):
    def setUp(self):
        box = Branchbox(connect(transport=InMemoryControl()))
        self.server = make_server(box, "127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _request(self, method, path="/"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=5)
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, headers, body

    def test_every_non_get_verb_is_clean_405(self):
        for method in ("POST", "PUT", "DELETE", "PATCH",
                       "OPTIONS", "TRACE"):
            status, headers, _ = self._request(method)
            self.assertEqual(status, 405, method)
            self.assertEqual(headers.get("allow"), "GET, HEAD", method)
            self.assertIn("default-src 'none'",
                          headers.get("content-security-policy", ""),
                          method)

    def test_security_headers_on_success(self):
        status, headers, _ = self._request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertIn("camera=()",
                      headers.get("permissions-policy", ""))
        self.assertEqual(headers.get("cross-origin-resource-policy"),
                         "same-origin")
        self.assertEqual(headers.get("cache-control"), "no-store")


if __name__ == "__main__":
    unittest.main()
