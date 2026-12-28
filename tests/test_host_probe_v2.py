"""Host probe v2 + fork marker cut-short regression tests.

29 Dec 2026 jalan baru: host probe v1 asked whois about one
UDP-route address on one declared port and re-exec'd 59 times
against the same door (guest serving, host serving, probe
never passed). v2 enumerates every own IPv4 candidate, asks
declared + fallback ports, verifier binds strictly; host
fallback serves real whois on the same address. Marker verify
retries read_stream cut-short bounded, then exec sha256sum.
"""
import hashlib
import importlib.util
import json
import pathlib
import sys
import unittest
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))
spec = importlib.util.spec_from_file_location(
    "guest_host_live_slot",
    ROOT / "examples" / "guest_host_live_slot.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
MACHINE = "mch_proof"


def cand(self_addr, port, machine=MACHINE, found=True):
    return {"self": self_addr, "port": port, "whois": {
        "address": self_addr, "machine": machine, "found": found}}


class CandidateProbeTests(unittest.TestCase):
    def test_second_candidate_passes_when_route_source_wrong(self):
        # Route source names another machine (shared NAT); the
        # virtax-network candidate names this machine. v1 could
        # never pass this; v2 must, via the second candidate.
        text = json.dumps({"self": "10.0.2.15", "candidates": [
            cand("10.0.2.15", 80, machine="mch_other"),
            cand("10.64.0.2", 80)]})
        got = mod.parse_probe_reply(
            text, expected_machine=MACHINE, declared_port=80)
        self.assertEqual(got["self"], "10.64.0.2")
        self.assertEqual(got["port"], 80)
        self.assertIs(got["via_fallback"], False)

    def test_fallback_port_pass_is_labelled(self):
        text = json.dumps({"self": "10.64.0.2", "candidates": [
            {"self": "10.64.0.2", "port": 80,
             "error": "URLError: Connection refused"},
            cand("10.64.0.2", 8080)]})
        got = mod.parse_probe_reply(
            text, expected_machine=MACHINE, declared_port=80)
        self.assertEqual(got["port"], 8080)
        self.assertIs(got["via_fallback"], True)

    def test_no_candidate_passes_fail_closed(self):
        cases = [
            [cand("10.64.0.2", 80, machine="mch_other")],
            [cand("10.64.0.2", 80, found=False)],
            [cand("127.0.0.1", 80)],  # loopback never binds
            [{"self": "10.64.0.2", "port": "80", "whois": {
                "address": "10.64.0.2", "machine": MACHINE,
                "found": True}}],  # non-int port
            [{"self": "10.64.0.2", "port": True, "whois": {
                "address": "10.64.0.2", "machine": MACHINE,
                "found": True}}],
            [cand("10.64.0.2", 80)] * 33,  # oversized list
            [],
        ]
        for candidates in cases:
            text = json.dumps(
                {"self": "10.64.0.2", "candidates": candidates})
            self.assertIsNone(mod.parse_probe_reply(
                text, expected_machine=MACHINE, declared_port=80),
                candidates)

    def test_mismatched_echo_candidate_fails(self):
        entry = cand("10.64.0.2", 80)
        entry["whois"]["address"] = "10.64.0.7"
        text = json.dumps({"candidates": [entry]})
        self.assertIsNone(mod.parse_probe_reply(
            text, expected_machine=MACHINE, declared_port=80))

    def test_probe_script_enumerates_and_tries_both_ports(self):
        script = mod.probe_script("10.64.0.10", 80, 10)
        compile(script, "<probe>", "exec")
        self.assertIn("candidates", script)
        self.assertIn("getaddrinfo", script)
        self.assertIn("8080", script)
        # Declared == fallback must not double-ask.
        script2 = mod.probe_script("10.64.0.10", 8080, 10)
        compile(script2, "<probe>", "exec")
        self.assertIn("dict.fromkeys", script2)

    def test_short_line_labels_fallback(self):
        line = mod.short_result({
            "passed": True, "failed_legs": [], "cleanup": True,
            "host_via": "fallback", "host_attempts": 3})
        self.assertIn("host_via=fallback", line)
        self.assertIn("passed=true", line)


class MarkerCutShortTests(unittest.TestCase):
    def _box_with_branch(self):
        from virtax.testing import InMemoryControl
        from virtax import Client
        from branchbox import Branchbox
        client = Client(transport=InMemoryControl())
        box = Branchbox(client)
        sandbox = box.sandbox("docker.io/library/python:3.12-slim",
                              name="marker-src")
        point = box.checkpoint(sandbox)
        branch = box.fork(point, 1)[0]
        return box, branch

    def test_cut_short_then_exec_sha256sum_passes(self):
        box, branch = self._box_with_branch()
        expected = box.marker_sha256(branch.point)
        calls = {"stream": 0}

        def cut(machine, path):
            calls["stream"] += 1
            raise RuntimeError("file stream ended early")
            yield  # pragma: no cover
        box.client.machine.fs.read_stream = cut
        real_exec = box.client.machine.exec

        def fake_exec(machine, argv, **kw):
            if argv[0] == "sha256sum":
                return SimpleNamespace(
                    code=0, text=f"{expected}  {argv[1]}\n",
                    errors=b"")
            return real_exec(machine, argv, **kw)
        box.client.machine.exec = fake_exec
        import branchbox.core as core
        orig_sleep = core.time.sleep
        core.time.sleep = lambda _: None
        try:
            box._verify_branch(branch)
        finally:
            core.time.sleep = orig_sleep
        self.assertEqual(calls["stream"], 3)
        self.assertTrue(branch.verified)
        self.assertEqual(branch.marker_sha256, expected)

    def test_cut_short_retry_then_stream_passes(self):
        box, branch = self._box_with_branch()
        # Recover marker token hash via a fresh checkpoint path:
        # read_stream returns bytes whose hash is expected only
        # if we know token; instead patch expected to hash(b"x").
        digest = hashlib.sha256(b"x").hexdigest()
        box.adopt_point(branch.point, digest)
        attempts = {"n": 0}

        def flaky(machine, path):
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise RuntimeError("unavailable cut-short")
            yield b"x"
        box.client.machine.fs.read_stream = flaky
        import branchbox.core as core
        orig_sleep = core.time.sleep
        core.time.sleep = lambda _: None
        try:
            box._verify_branch(branch)
        finally:
            core.time.sleep = orig_sleep
        self.assertEqual(attempts["n"], 3)
        self.assertTrue(branch.verified)

    def test_hash_mismatch_never_retried_or_fallback(self):
        box, branch = self._box_with_branch()
        box.client.machine.fs.read_stream = \
            lambda m, p: iter([b"wrong"])
        exec_calls = []
        real_exec = box.client.machine.exec

        def fake_exec(machine, argv, **kw):
            exec_calls.append(argv)
            return real_exec(machine, argv, **kw)
        box.client.machine.exec = fake_exec
        with self.assertRaises(RuntimeError):
            box._verify_branch(branch)
        self.assertNotIn("sha256sum",
                         [a[0] for a in exec_calls])

    def test_parse_sha256sum_strict(self):
        from branchbox.core import _parse_sha256sum, _is_cut_short
        good = "a" * 64
        self.assertEqual(
            _parse_sha256sum(f"{good}  /path\n"), good)
        for bad in ("", "A" * 64 + "  /path", "abc  /path",
                    "sha256sum: no such file"):
            self.assertIsNone(_parse_sha256sum(bad), bad)
        self.assertTrue(_is_cut_short(
            RuntimeError("file stream ended early")))
        self.assertFalse(_is_cut_short(
            RuntimeError("permission denied")))


class PostgresForkRetryClassifyTests(unittest.TestCase):
    def test_is_cut_short(self):
        spec2 = importlib.util.spec_from_file_location(
            "postgres_fork_live",
            ROOT / "examples" / "postgres_fork_live.py")
        pg = importlib.util.module_from_spec(spec2)
        spec2.loader.exec_module(pg)
        self.assertTrue(pg.is_cut_short(
            RuntimeError("fork:unavailable:cut-short")))
        self.assertFalse(pg.is_cut_short(
            RuntimeError("outcome-unknown")))
        err = RuntimeError("x")
        err.code = "cut-short"
        self.assertTrue(pg.is_cut_short(err))


if __name__ == "__main__":
    unittest.main()
