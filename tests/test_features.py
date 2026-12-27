"""Competitor-gap features: hibernate-while-deciding, pin, nested fork,
idle scale-to-zero, CLI review gate across processes, transport guards."""
import contextlib, io, json, sys, tempfile, unittest, warnings
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from branchbox import AsyncBranchbox, Branchbox
from branchbox.cli import main
from virtax import aconnect, connect
from virtax.testing import AsyncFakeTransport, InMemoryControl
from virtax.transport import _warn_plaintext, parse_endpoint

def make():
    c = InMemoryControl(); b = Branchbox(connect(transport=c))
    s = b.sandbox("docker.io/library/alpine:3.20", command=["sleep", "infinity"])
    return c, b, s

class HibernateReviewTest(unittest.TestCase):
    def test_hold_wake_keep(self):
        c, b, s = make(); fs = b.client.machine.fs
        fs.mkdir(s, "/w"); fs.write(s, "/w/x", b"1")
        a, br = b.fork(b.checkpoint(s), 2)
        fs.write(br.machine, "/w/x", b"2")
        rev = b.hold_for_review(a, br, root="/w")
        self.assertEqual(br.state, "hibernated")
        self.assertIs(b.keep_approved(br, rev, approved_by="stellar"), br)
        # Frozen through re-verify + keep (TOCTOU guard); explicit
        # wake resumes it.
        self.assertEqual(br.state, "hibernated")
        b.wake(br)
        self.assertEqual(br.state, "running")
        self.assertEqual(list(b.branches), [br.name])
    def test_run_wakes_and_idle_hibernates(self):
        c, b, s = make(); br = b.fork(b.checkpoint(s), 1)[0]
        b.hibernate(br); self.assertEqual(br.state, "hibernated")
        self.assertEqual(b.run(br, ["true"]).code, 0)
        self.assertEqual(br.state, "running")
        self.assertEqual(b.hibernate_idle(0), [br.name])
        with self.assertRaises(ValueError): b.hibernate_idle(-1)
    def test_pin_and_nested_fork_lineage(self):
        c, b, s = make(); p = b.checkpoint(s)
        self.assertEqual(b.pin_point(p).id, p.id)
        br = b.fork(p, 1, pin_point=True)[0]
        subs = b.fork_branch(br, 2)
        self.assertTrue(all(x.parent == br.name for x in subs))
        self.assertTrue(all(x.verified for x in subs))
        self.assertEqual(b.meter()[subs[0].name]["parent"], br.name)

class AsyncFeatureTest(unittest.IsolatedAsyncioTestCase):
    async def test_async_hold_and_nested(self):
        b = AsyncBranchbox(aconnect(transport=AsyncFakeTransport(InMemoryControl())))
        s = await b.sandbox("docker.io/library/alpine:3.20",
                            command=["sleep", "infinity"])
        await b.client.machine.fs.mkdir(s, "/w")
        a, br = await b.fork(await b.checkpoint(s), 2)
        rev = await b.hold_for_review(a, br, root="/w")
        self.assertEqual(br.state, "hibernated")
        self.assertIs(await b.keep_approved(br, rev, approved_by="stellar"), br)
        subs = await b.fork_branch(br, 1)
        self.assertEqual(subs[0].parent, br.name)

class CliGateTest(unittest.TestCase):
    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(list(argv))
        return code, out.getvalue()
    def test_review_hold_keep_approved_across_processes(self):
        with tempfile.TemporaryDirectory() as d:
            state = str(Path(d) / "state.json")
            code, _ = self.run_cli("--fake", "branch", "--state", state,
                                   "--branches", "2")
            self.assertEqual(code, 0)
            code, out = self.run_cli("--fake", "review", "--state", state,
                                     "branch-0", "branch-1", "--hold")
            self.assertEqual(code, 0)
            digest = json.loads(out[out.index("{"):])["digest"]
            code, out = self.run_cli(
                "--fake", "keep-approved", "--state", state, "branch-1",
                "--left", "branch-0", "--digest", digest,
                "--approved-by", "stellar")
            self.assertEqual(code, 0, out)
            saved = json.loads(Path(state).read_text())
            self.assertEqual(list(saved["branches"]), ["branch-1"])
            code, out = self.run_cli("--fake", "hibernate", "--state", state,
                                     "branch-1")
            self.assertEqual(code, 0)
            code, out = self.run_cli("--fake", "rollback", "--state", state,
                                     "--replace", "branch-1")
            self.assertEqual(code, 0, out)

class TransportGuardTest(unittest.TestCase):
    def test_ipv6_endpoints(self):
        self.assertEqual(parse_endpoint("[::1]:7400").target, "[::1]:7400")
        self.assertEqual(parse_endpoint("::1").target, "[::1]:7400")
        self.assertEqual(parse_endpoint("10.0.0.5:7401").port, 7401)
        for bad in ("host:0", "host:99999", "user@host", "ho st", "[::1"):
            with self.assertRaises(Exception): parse_endpoint(bad)
    def test_plaintext_warning_only_public(self):
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            _warn_plaintext(parse_endpoint("8.8.8.8"), "key")
            _warn_plaintext(parse_endpoint("10.0.2.15"), "key")
            _warn_plaintext(parse_endpoint("https://api.example.com"), "key")
            self.assertEqual(len(w), 1)

if __name__ == "__main__":
    unittest.main()
