"""Second audit pass: egress costumes, verified semantics, snapshot
completeness, exec caps, review bounds."""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from branchbox import Branchbox, normalize_egress
from virtax import connect
from virtax.convert import egress_in
from virtax.models import FsEntry
from virtax.testing import InMemoryControl

def make():
    c = InMemoryControl(); b = Branchbox(connect(transport=c))
    s = b.sandbox("docker.io/library/alpine:3.20", command=["sleep", "infinity"])
    return c, b, s

class EgressCostumes(unittest.TestCase):
    def test_empty_and_missing_action_rejected(self):
        for bad in ([], [{"to": "203.0.113.0/24"}],
                    [{"action": "allow", "to": "203.0.113.0/24", "ports": None}]):
            with self.assertRaises(ValueError): normalize_egress(bad)
    def test_cross_port_and_proto_split_rejected(self):
        for rules in (
            [{"action": "allow", "to": "0.0.0.0/1", "ports": [{"from": 1, "to": 32767}]},
             {"action": "allow", "to": "128.0.0.0/1", "ports": [{"from": 32768, "to": 65535}]}],
            [{"action": "allow", "to": "0.0.0.0/1", "protocol": "tcp"},
             {"action": "allow", "to": "128.0.0.0/1", "protocol": "udp"}]):
            with self.assertRaises(ValueError): normalize_egress(rules)
    def test_nat64_embedded_v4_rejected(self):
        with self.assertRaises(ValueError):
            normalize_egress("allowlist", allow=["64:ff9b::/96"])
        normalize_egress("allowlist", allow=["64:ff9b::cb00:7107/128"])
    def test_allow_entry_ports_strict(self):
        self.assertEqual(
            normalize_egress("allowlist", allow=[{"to": "203.0.113.0/24", "ports": 8443}])[1][0]["ports"],
            [8443])
        for bad in ({"to": "203.0.113.0/24", "ports": None},
                    {"to": "203.0.113.0/24", "ports": []}):
            with self.assertRaises(ValueError):
                normalize_egress("allowlist", allow=[bad])
        with self.assertRaises(ValueError):
            normalize_egress("allowlist", allow="203.0.113.0/24")
    def test_wire_egress_strict(self):
        for bad in ([], [{"action": "permit", "to": "0.0.0.0/0", "ports": [443]}],
                    [{"action": "allow", "to": "0.0.0.0/0"}],
                    [{"action": "allow", "to": "0.0.0.0/0", "ports": []}],
                    [{"action": "allow", "to": "0.0.0.0/0", "ports": [443], "protocol": "icmp"}]):
            with self.assertRaises(ValueError): egress_in(bad)
        wire = egress_in([{"action": "Allow", "to": "203.0.113.0/24", "ports": [443]}])
        self.assertEqual(wire["rules"]["rules"][0]["action"], "ACTION_ALLOW")

class VerifiedSemantics(unittest.TestCase):
    def test_external_point_fork_is_unverified_until_adopted(self):
        c, b, s = make()
        point = b.client.machine.capture(s, name="ext", wait=True)
        br = b.fork(point, 1)[0]
        self.assertFalse(br.verified)
        with self.assertRaises(RuntimeError): b.keep_winner(br)
        self.assertTrue(b.discard(br, force=True))
    def test_adopt_point_enables_verification(self):
        c, b, s = make(); point = b.checkpoint(s)
        other = Branchbox(connect(transport=c))
        other.adopt_point(point, b.marker_sha256(point))
        self.assertTrue(other.fork(point, 1)[0].verified)
        with self.assertRaises(ValueError): other.adopt_point(point, "zz")

class SnapshotCompleteness(unittest.TestCase):
    def test_empty_dir_and_mode_change_visible(self):
        c, b, s = make(); fs = b.client.machine.fs
        fs.mkdir(s, "/w"); fs.write(s, "/w/x", b"hi")
        a, br = b.fork(b.checkpoint(s), 2)
        fs.mkdir(br.machine, "/w/empty")
        d = b.diff(a, br, "/w")
        self.assertIn("/w/empty", d.added); self.assertFalse(d.identical)
        orig = fs.list
        def lst(m, p):
            es = orig(m, p)
            for e in es:
                if e.path == "/w/x":
                    e.mode = 0o100777 if m.id == br.machine.id else 0o100644
            return es
        fs.list = lst
        self.assertIn("/w/x", b.diff(a, br, "/w").changed)
    def test_special_file_recorded_not_read(self):
        c, b, s = make(); br = b.fork(b.checkpoint(s), 1)[0]
        b.client.machine.fs.list = lambda m, p: [FsEntry("pipe", "/w/pipe", "fifo", 0)]
        def boom(m, p): raise AssertionError("must not read fifo")
        b.client.machine.fs.read_stream = boom
        self.assertEqual(b.snapshot(br, "/w")["/w/pipe"].type, "fifo")
    def test_root_slash_and_bounds_types(self):
        c, b, s = make(); br = b.fork(b.checkpoint(s), 1)[0]
        b.client.machine.fs.list = lambda m, p: (
            [FsEntry("x", "/x", "file", 1)] if p == "/" else [])
        b.client.machine.fs.read_stream = lambda m, p: iter([b"x"])
        self.assertIn("/x", b.snapshot(br, "/"))
        with self.assertRaises(ValueError): b.snapshot(br, "/w", max_files=True)
        with self.assertRaises(ValueError): b.snapshot(br, None)

class RunGuards(unittest.TestCase):
    def test_command_and_registry_and_output_cap(self):
        c, b, s = make(); br = b.fork(b.checkpoint(s), 1)[0]
        with self.assertRaises(ValueError): b.run(br, "echo hi")
        with self.assertRaises(Exception): b.run(br, ["echo", "hello"], max_output_bytes=2)
        b.discard(br)
        with self.assertRaises(ValueError): b.run(br, ["true"])
        with self.assertRaises(ValueError): b.set_egress(br, "open")
    def test_fork_caps_and_allow_generator(self):
        c, b, s = make(); p = b.checkpoint(s)
        with self.assertRaises(ValueError): b.fork(p, 257)
        with self.assertRaises(ValueError): b.fork(p, 1, prefix="../x")
        brs = b.fork(p, 2, egresses=["allowlist", "allowlist"],
                     allow=iter(["203.0.113.0/24"]))
        self.assertEqual(len(brs), 2)

class ReviewBounds(unittest.TestCase):
    def test_keep_approved_reuses_review_bounds(self):
        # A truncated (size-only) fingerprint cannot gate a keep:
        # review refuses until the bound hashes every file, then
        # keep_approved reuses that bound.
        c, b, s = make(); fs = b.client.machine.fs
        fs.mkdir(s, "/w"); fs.write(s, "/w/big", b"x" * 100)
        a, br = b.fork(b.checkpoint(s), 2)
        with self.assertRaises(ValueError):
            b.review(a, br, "/w", max_hash_bytes=10)
        rev = b.review(a, br, "/w", max_hash_bytes=1000)
        self.assertIs(b.keep_approved(br, rev, approved_by="stellar"), br)

if __name__ == "__main__":
    unittest.main()
