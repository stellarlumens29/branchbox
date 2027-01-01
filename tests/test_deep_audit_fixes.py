import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from branchbox import normalize_egress
from branchbox.live_evidence import score_live_evidence
from branchbox.policy import EgressPolicy
from branchbox.systems import compile_ebpf_egress
from virtax.convert import egress_in

PG = "POSTGRES-FORK-RESULT passed=true cleanup=true lsn=0/1"
BASE = [
    'EGRESS-PROOF {"positive_control": true}',
    "EBPF-LOAD-RESULT passed=true cleanup=true",
    "BENCHMARK-RESULT checkpoint_mean_s=0.112 fork_mean_s=0.134",
]

class DeepAuditFixes(unittest.TestCase):
    def test_cidr_host_bits_rejected_everywhere(self):
        for fn in (lambda: normalize_egress("allowlist", allow=["203.0.113.10/24"]),
                   lambda: egress_in([{"action": "allow", "to": "203.0.113.10/24", "ports": [443]}]),
                   lambda: EgressPolicy.from_entries([("203.0.113.10/24", 443)]),
                   lambda: compile_ebpf_egress([("203.0.113.10/24", 443)])):
            with self.assertRaises(ValueError):
                fn()

    def test_allowlist_default_protocol_tcp_not_udp(self):
        for entry in ("203.0.113.0/24", ("203.0.113.0/24", [443]),
                      {"to": "203.0.113.0/24"}):
            _, rules = normalize_egress("allowlist", allow=[entry])
            self.assertEqual(rules[0]["protocol"], "tcp")

    def test_scorer_anchored_dedupe_host_required(self):
        # prose substrings award nothing
        r = score_live_evidence(["guest_echo=true host_probe=true checkpoint fork 0.112"])
        self.assertEqual(r["score"], 0)
        # passed=true alone (host leg failed) awards neither guest nor host
        host_fail = ("BRANCHBOX-PROOF-RESULT passed=true guest_echo=true "
                     "host_probe=false cleanup=true")
        r = score_live_evidence(BASE + [host_fail, PG])
        self.assertEqual(r["breakdown"]["host_probe_live"], 0)
        self.assertEqual(r["breakdown"]["guest_echo_live"], 0)
        # identical PG line x3 is one pass, not a streak
        host = ("BRANCHBOX-PROOF-RESULT passed=true guest_echo=true "
                "host_probe=true cleanup=true")
        r = score_live_evidence(BASE + [host, PG, PG, PG])
        self.assertEqual(r["postgres_streak"], 1)
        self.assertFalse(r["gate_90"] and r["postgres_streak"] >= 3)
        with self.assertRaises(TypeError):
            score_live_evidence("POSTGRES-FORK-RESULT passed=true cleanup=true")

    def test_stale_docs_carry_superseded_banner(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        for rel in ("docs/GUEST_HOST_PROOF.md", "docs/POSTGRES_FORK_PROOF.md",
                    "docs/POSITIONING.md", "docs/SYSTEMS_DEPTH.md",
                    "docs/EBPF_HOST_PROOF.md", "docs/LIVE_PROOF_RUNNER.md",
                    "docs/SUPPLY_CHAIN.md", "ARCHITECTURE.md", "CONTRIBUTING.md"):
            with open(os.path.join(root, rel)) as fh:
                self.assertIn("Status update 1 Jan 2027", fh.read(600), rel)

    def test_publish_workflow_gated_sha_pinned(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "docs/workflows/publish-pypi.yml")) as fh:  # prepared gated copy
            text = fh.read()
        self.assertIn("needs: test", text)
        self.assertIn("needs: build", text)
        for line in text.splitlines():
            if "uses:" in line:
                self.assertRegex(line, r"@[0-9a-f]{40}\s+# v")

if __name__ == "__main__":
    unittest.main()
