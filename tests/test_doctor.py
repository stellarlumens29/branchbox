"""branchbox doctor: offline judge self-check, with negative controls
proving each safety check actually fails when the invariant breaks."""
import contextlib
import io
import json
import os
import pathlib
import sys
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from branchbox import cli, doctor  # noqa: E402
from branchbox.core import Branchbox  # noqa: E402

EXPECTED = ["python_version", "package_version", "virtax_descriptor",
            "egress_fail_closed", "attestation_tamper", "ebpf_compiler",
            "dashboard_defaults", "systems_evidence",
            "dashboard_malformed_snapshot", "policy_equivalence"]


class DoctorTest(unittest.TestCase):
    def test_all_checks_pass_fast_and_named(self):
        start = time.monotonic()
        report = doctor.run_doctor()
        self.assertLess(time.monotonic() - start, 10)
        self.assertTrue(report["passed"], report)
        self.assertEqual([c["name"] for c in report["checks"]], EXPECTED)
        self.assertTrue(all(c["passed"] and c["detail"]
                            for c in report["checks"]))

    def test_cli_doctor_json_exit_zero_no_secrets(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ,
                             {"VIRTAX_API_KEY": "doctor-secret-canary"}), \
                contextlib.redirect_stdout(out):
            code = cli.main(["doctor", "--json"])
        self.assertEqual(code, 0)
        self.assertNotIn("doctor-secret-canary", out.getvalue())
        report = json.loads(out.getvalue())
        self.assertTrue(report["passed"])
        self.assertEqual(len(report["checks"]), len(EXPECTED))

    def test_cli_doctor_human_and_failure_exit_one(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["doctor"]), 0)
        self.assertIn("PASS egress_fail_closed", out.getvalue())
        failing = {"passed": False, "checks": [
            {"name": "egress_fail_closed", "passed": False,
             "detail": "broken"}]}
        out = io.StringIO()
        with mock.patch.object(doctor, "run_doctor", return_value=failing), \
                contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["doctor", "--json"]), 1)
        self.assertFalse(json.loads(out.getvalue())["passed"])

    def test_egress_check_fails_when_catchalls_missing(self):
        real = doctor.normalize_egress

        def broken(egress="off", allow=None):
            if egress == "allowlist":
                return "allowlist", [{"action": "allow",
                                      "to": "203.0.113.0/24"}]
            return real(egress, allow)

        with mock.patch.object(doctor, "normalize_egress", broken):
            passed, detail = doctor._check_egress()
            self.assertFalse(passed)
            self.assertIn("catch-alls", detail)
            self.assertFalse(doctor.run_doctor()["passed"])

    def test_egress_check_fails_when_bad_cidr_accepted(self):
        real = doctor.normalize_egress

        def broken(egress="off", allow=None):
            try:
                return real(egress, allow)
            except ValueError:
                label, rules = real("allowlist",
                                    allow=[("203.0.113.0/24", [443])])
                return label, rules

        with mock.patch.object(doctor, "normalize_egress", broken):
            passed, detail = doctor._check_egress()
        self.assertFalse(passed)
        self.assertIn("must refuse", detail)

    def test_attestation_check_fails_when_verify_always_true(self):
        with mock.patch.object(Branchbox, "verify_attestation",
                               classmethod(lambda cls, bundle: True)):
            passed, detail = doctor._check_attestation()
        self.assertFalse(passed)
        self.assertIn("still verifies", detail)

    def test_ebpf_check_fails_when_ipv6_accepted(self):
        with mock.patch.object(
                doctor, "compile_ebpf_egress",
                lambda allow: "return TC_ACT_SHOT; /* default deny */"), \
                mock.patch.object(doctor, "verify_ebpf_source",
                                  lambda src: {"passed": True,
                                               "checks": {}}):
            passed, detail = doctor._check_ebpf()
        self.assertFalse(passed)
        self.assertIn("must refuse", detail)

    def test_raising_check_is_classified_not_fatal(self):
        def boom():
            raise RuntimeError("synthetic doctor failure")

        with mock.patch.object(doctor, "CHECKS",
                               (("boom", boom),) + doctor.CHECKS[1:]):
            report = doctor.run_doctor()
        self.assertFalse(report["passed"])
        self.assertEqual(report["checks"][0]["name"], "boom")
        self.assertIn("RuntimeError", report["checks"][0]["detail"])
        self.assertTrue(all(c["passed"] for c in report["checks"][1:]))


if __name__ == "__main__":
    unittest.main()
