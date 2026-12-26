import os, stat, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from branchbox import AsyncBranchbox, Branchbox, normalize_egress
from virtax import aconnect, connect
from virtax.testing import AsyncFakeTransport, InMemoryControl
from virtax.models import FsEntry

def make():
    c = InMemoryControl(); b = Branchbox(connect(transport=c))
    s = b.sandbox("docker.io/library/alpine:3.20", command=["sleep", "infinity"])
    return c, b, s

class Audit2(unittest.TestCase):
    def test_snapshot_traversal_blocked(self):
        c, b, s = make(); br = b.fork(b.checkpoint(s), 1)[0]
        b.client.machine.fs.list = lambda m, p: [FsEntry("x", "/w/../etc/passwd", "file", 3)]
        b.client.machine.fs.read_stream = lambda m, p: iter([b"sec"])
        with self.assertRaises(ValueError): b.snapshot(br, "/w")
        with self.assertRaises(ValueError): b.snapshot(br, "relative/root")

    def test_egress_strict(self):
        for bad in (
            [{"action": "allow", "to": "203.0.113.0/24", "protocoll": "udp"}],
            [{"action": "allow", "to": "::ffff:0:0/96"}],
        ):
            with self.assertRaises(ValueError): normalize_egress(bad)
        for ports in ([True], [443.9], [{}], [(443,)], ["443"]):
            with self.assertRaises(ValueError):
                normalize_egress("allowlist", allow=[("203.0.113.0/24", ports)])
        with self.assertRaises(ValueError):
            normalize_egress("allowlist", allow=["::ffff:0:0/96"])
        # a single mapped host stays allowed
        normalize_egress("allowlist", allow=["::ffff:203.0.113.7/128"])

    def test_fork_validation(self):
        c, b, s = make(); p = b.checkpoint(s)
        for kw in ({"count": True}, {"count": 0}):
            with self.assertRaises(ValueError): b.fork(p, **kw)
        with self.assertRaises(ValueError): b.fork(p, 1, ttl=-1)
        with self.assertRaises(ValueError): b.fork(p, 1, ttl=float("inf"))

    def test_cli_state_owner_only(self):
        from branchbox.cli import _open_box, _save_state
        client, box, control = _open_box(True)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            _save_state(path, box, fake=True, control=control)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

class AsyncAudit2(unittest.IsolatedAsyncioTestCase):
    async def test_async_fork_verify_failure_no_leak(self):
        b = AsyncBranchbox(aconnect(transport=AsyncFakeTransport(InMemoryControl())))
        s = await b.sandbox("docker.io/library/alpine:3.20", command=["sleep", "infinity"])
        p = await b.checkpoint(s)
        async def boom(br): raise RuntimeError("verify boom")
        b._verify_branch = boom
        with self.assertRaises(RuntimeError): await b.fork(p, 2)
        self.assertEqual(b.branches, {})
