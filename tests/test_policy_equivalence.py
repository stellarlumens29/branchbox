"""One policy, two targets: canonical form + equivalence proof.

The negative controls matter most: a tampered eBPF port, an unclosed
virtax rule list, an extra narrowing deny, and a protocol-less allow
must all fail the proof, or the proof is decoration.
"""
import copy
import unittest

from branchbox import EgressPolicy, policy_equivalence


def policy():
    return EgressPolicy.from_entries([
        ("203.0.113.0/25", 443),
        ("203.0.113.128/25", 443),          # merges to /24
        ("198.51.100.0/24", 53, "udp"),
    ])


class CanonicalForm(unittest.TestCase):
    def test_adjacent_cidrs_merge_and_digest_is_spelling_invariant(self):
        merged = policy()
        spelled = EgressPolicy.from_entries([
            ("198.51.100.0/24", 53, "udp"),
            ("203.0.113.0/24", 443, "tcp"),
        ])
        self.assertEqual(merged.rules, spelled.rules)
        self.assertEqual(merged.digest, spelled.digest)
        self.assertIn(("203.0.113.0/24", 443, "tcp"), merged.rules)

    def test_empty_policy_is_egress_off_on_both_targets(self):
        off = EgressPolicy.from_entries([])
        self.assertIs(off.to_virtax_rules(), False)
        self.assertTrue(off.equivalence()["passed"])
        self.assertFalse(off.allows("203.0.113.9", 443))

    def test_allows_decision_function(self):
        p = policy()
        self.assertTrue(p.allows("203.0.113.9", 443))
        self.assertFalse(p.allows("203.0.113.9", 443, "udp"))
        self.assertFalse(p.allows("203.0.113.9", 80))
        self.assertFalse(p.allows("192.0.2.9", 443))
        self.assertFalse(p.allows("not-an-ip", 443))
        self.assertFalse(p.allows("2001:db8::1", 443))
        self.assertFalse(p.allows("203.0.113.9", True))
        self.assertFalse(p.allows(0xCB007109, 443))  # int is not an IP

    def test_explain_names_every_allow_and_the_deny(self):
        lines = policy().explain()
        self.assertEqual(len(lines), 3)
        self.assertIn("deny everything else", lines[-1])


class Refusals(unittest.TestCase):
    def test_costumes_refused(self):
        bad = [
            [("0.0.0.0/0", 443)],                       # catch-all
            [("0.0.0.0/1", 443), ("128.0.0.0/1", 443)],  # split, same port
            [("0.0.0.0/1", 443), ("128.0.0.0/1", 53, "udp")],  # split, ports
            [("2001:db8::/32", 443)],                   # IPv6: never dropped
            [("203.0.113.0/24", True)],                 # bool port
            [("203.0.113.0/24", 443.0)],                # float port
            [("203.0.113.0/24", 0)],
            [("203.0.113.0/24", 443, "icmp")],
            ["203.0.113.0/24"],                         # ambiguous string
            [{"to": "203.0.113.0/24", "port": 443, "action": "allow"}],
            [(12345, 443)],                             # int CIDR
        ]
        for entries in bad:
            with self.assertRaises(ValueError, msg=repr(entries)):
                EgressPolicy.from_entries(entries)

    def test_entry_cap_bites_during_iteration(self):
        def endless():
            while True:
                yield ("203.0.113.0/24", 443)
        with self.assertRaises(ValueError):
            EgressPolicy.from_entries(endless())


class EquivalenceProof(unittest.TestCase):
    def test_both_targets_match_canonical(self):
        verdict = policy().equivalence()
        self.assertTrue(verdict["passed"], verdict)
        self.assertTrue(verdict["virtax_matches"])
        self.assertTrue(verdict["ebpf_matches"])
        self.assertEqual(verdict["rules"], 2)

    def test_tampered_ebpf_port_fails(self):
        p = policy()
        forged = p.to_ebpf_source().replace("htons(443)", "htons(444)")
        verdict = policy_equivalence(p, p.to_virtax_rules(), forged)
        self.assertFalse(verdict["passed"])
        self.assertTrue(verdict["virtax_matches"])
        self.assertFalse(verdict["ebpf_matches"])

    def test_tampered_virtax_range_fails(self):
        p = policy()
        rules = copy.deepcopy(p.to_virtax_rules())
        rules[0]["to"] = "203.0.112.0/24"
        verdict = policy_equivalence(p, rules, p.to_ebpf_source())
        self.assertFalse(verdict["passed"])
        self.assertFalse(verdict["virtax_matches"])

    def test_unclosed_virtax_rules_fail(self):
        # Allow rules alone: virtax default-allow leaves the rest open.
        p = policy()
        rules = [r for r in p.to_virtax_rules() if r["action"] == "allow"]
        verdict = policy_equivalence(p, rules, p.to_ebpf_source())
        self.assertFalse(verdict["passed"])

    def test_extra_narrowing_deny_fails(self):
        p = policy()
        rules = copy.deepcopy(p.to_virtax_rules())
        rules.insert(0, {"action": "deny", "to": "203.0.113.0/24",
                         "ports": [443], "protocol": "tcp"})
        verdict = policy_equivalence(p, rules, p.to_ebpf_source())
        self.assertFalse(verdict["passed"])

    def test_catchalls_must_close_not_open(self):
        p = policy()
        rules = p.to_virtax_rules()
        reordered = rules[-2:] + rules[:-2]
        verdict = policy_equivalence(p, reordered, p.to_ebpf_source())
        self.assertFalse(verdict["passed"])

    def test_protocol_less_allow_is_not_tcp(self):
        p = policy()
        rules = copy.deepcopy(p.to_virtax_rules())
        del rules[0]["protocol"]
        verdict = policy_equivalence(p, rules, p.to_ebpf_source())
        self.assertFalse(verdict["passed"])

    def test_malformed_artefacts_answer_false_never_raise(self):
        p = policy()
        for value, source in [(None, None), ("open", 42), ([{}], ""),
                              (True, p.to_ebpf_source())]:
            verdict = policy_equivalence(p, value, source)
            self.assertFalse(verdict["passed"], (value, source))
        self.assertFalse(policy_equivalence(
            "not-a-policy", p.to_virtax_rules(),
            p.to_ebpf_source())["passed"])


if __name__ == "__main__":
    unittest.main()
