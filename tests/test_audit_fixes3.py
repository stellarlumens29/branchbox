"""Audit fixes round 3: rollback identity/TTL, network lifecycle,
malformed attestation/dashboard input, auth-header crash, event-journal
race, raw-egress fail-open, CLI state validation/persistence, endpoint
and bytes-input guards. Every test reproduces a bug found by probing
the previous HEAD (da1190b)."""
import asyncio
import http.client
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from branchbox import AsyncBranchbox, Branchbox, normalize_egress
from branchbox.cli import main as cli_main
from branchbox.server import dashboard_html, make_server, prometheus
from virtax import aconnect, connect
from virtax.testing import AsyncFakeTransport, InMemoryControl
from virtax.transport import parse_endpoint
from virtax.errors import VirtaxError

IMG = "docker.io/library/python:3.12-slim"


def handler(machine, command, stdin=b""):
    if command and command[0] == "fail":
        return (3, b"boom", b"")
    return (0, b"ok", b"")


def make(ttl=None, **fork_kw):
    control = InMemoryControl(exec_handler=handler)
    box = Branchbox(connect(transport=control))
    sandbox = box.sandbox(IMG, command=["sleep", "infinity"])
    branch = box.fork(box.checkpoint(sandbox), 1, ttl=ttl, **fork_kw)[0]
    return control, box, sandbox, branch


class RollbackIdentityTest(unittest.TestCase):
    def test_transactional_rollback_keeps_name_ttl_metering(self):
        _, box, _, branch = make(ttl=100)
        box.run(branch, ["true"])
        expires = branch.expires_at
        txn = box.run_transactional(branch, ["fail"])
        # Same logical branch: not branch-0-0, not immortal, metering kept
        self.assertEqual(txn.branch.name, "branch-0")
        self.assertIs(box.get("branch-0"), txn.branch)
        self.assertEqual(txn.branch.expires_at, expires)
        self.assertEqual(txn.branch.execs, 2)
        for _ in range(5):  # name must not grow per rollback
            txn = box.run_transactional(txn.branch, ["fail"])
            self.assertEqual(txn.branch.name, "branch-0")
            self.assertEqual(txn.branch.expires_at, expires)

    def test_async_rollback_keeps_identity(self):
        async def go():
            control = InMemoryControl(exec_handler=handler)
            box = AsyncBranchbox(aconnect(
                transport=AsyncFakeTransport(control)))
            sandbox = await box.sandbox(IMG, command=["sleep", "infinity"])
            branch = (await box.fork(await box.checkpoint(sandbox), 1,
                                     ttl=100))[0]
            expires = branch.expires_at
            txn = await box.run_transactional(branch, ["fail"])
            self.assertEqual(txn.branch.name, branch.name)
            self.assertEqual(txn.branch.expires_at, expires)
        asyncio.run(go())


class NetworkLifecycleTest(unittest.TestCase):
    def test_branch_network_named_and_removed_on_discard(self):
        control, box, _, branch = make()
        self.assertTrue(branch.network_name)
        self.assertIn(branch.network_id, control.networks)
        snap = box.dashboard_snapshot()
        self.assertEqual(snap["branches"][branch.name]["network"],
                         branch.network_name)
        before = len(control.networks)
        box.discard(branch, force=True)
        self.assertEqual(len(control.networks), before - 1)
        self.assertNotIn(branch.network_id, control.networks)

    def test_fork_partial_failure_leaks_no_networks(self):
        control, box, sandbox, branch = make()
        point = box.checkpoint(sandbox)
        before = len(control.networks)
        orig = box.client.machine.create
        calls = [0]

        def flaky(**kw):
            calls[0] += 1
            if calls[0] == 2:
                raise RuntimeError("create blew up")
            return orig(**kw)
        box.client.machine.create = flaky
        try:
            with self.assertRaises(RuntimeError):
                box.fork(point, 3)
        finally:
            box.client.machine.create = orig
        self.assertEqual(len(control.networks), before)

    def test_shared_network_not_removed_on_discard(self):
        control = InMemoryControl(exec_handler=handler)
        box = Branchbox(connect(transport=control))
        sandbox = box.sandbox(IMG, command=["sleep", "infinity"],
                              isolate=False)
        branch = box.fork(box.checkpoint(sandbox), 1, isolate=False)[0]
        shared_id = branch.network_id
        box.discard(branch, force=True)
        self.assertIn(shared_id, control.networks)

    def test_sandbox_env_support_and_validation(self):
        control = InMemoryControl(exec_handler=handler)
        box = Branchbox(connect(transport=control))
        seen = {}
        orig = box.client.machine.create
        def capture(**kw):
            seen.update(kw)
            return orig(**kw)
        box.client.machine.create = capture
        try:
            box.sandbox(IMG, env={"POSTGRES_HOST_AUTH_METHOD": "trust"})
        finally:
            box.client.machine.create = orig
        self.assertEqual(seen["env"],
                         {"POSTGRES_HOST_AUTH_METHOD": "trust"})
        for bad in ({"9BAD": "x"}, {"OK": 1}, {"OK": "a\0b"},
                    [("OK", "x")]):
            with self.assertRaises(ValueError):
                box.sandbox(IMG, env=bad)

    def test_discard_sandbox_removes_its_network(self):
        control = InMemoryControl(exec_handler=handler)
        box = Branchbox(connect(transport=control))
        sandbox = box.sandbox(IMG, command=["sleep", "infinity"])
        self.assertEqual(len(control.networks), 1)
        box.discard_sandbox(sandbox)
        self.assertEqual(len(control.networks), 0)
        self.assertNotIn(sandbox.id, control.machines)


class MalformedInputTest(unittest.TestCase):
    def test_attestation_and_dashboard_survive_malformed_timeline(self):
        _, box, _, branch = make()
        branch.timeline = [{"label": "x", "blob": b"\x00"}, "junk", None,
                           {"code": float("nan")}]
        bundle = box.attestation(branch)
        json.dumps(bundle)  # bundle must stay serialisable
        self.assertTrue(Branchbox.verify_attestation(bundle))
        snap = box.dashboard_snapshot()
        json.dumps(snap)

    def test_verify_attestation_never_raises(self):
        circ = {}
        circ["self"] = circ
        for bundle in (None, [], "x", {"timeline": "nope"},
                       {"timeline": [None]},
                       {"timeline": [{"x": b"y", "chain": "0"}],
                        "timeline_digest": "0"},
                       {"timeline": [circ], "timeline_digest": "x"},
                       {"timeline": [{"code": float("nan"),
                                      "chain": "0"}],
                        "timeline_digest": "0"}):
            self.assertFalse(Branchbox.verify_attestation(bundle), bundle)

    def test_timeline_step_count_not_double_counted(self):
        _, box, _, branch = make()
        branch.timeline = [{"label": "rewind", "point": "p", "code": None,
                            "committed": True, "rolled_back": True}]
        self.assertEqual(box.dashboard_snapshot()["timeline"]["steps"], 1)

    def test_dashboard_and_metrics_numeric_injection(self):
        _, box, _, _ = make()
        snap = box.dashboard_snapshot()
        name = next(iter(snap["branches"]))
        snap["branches"][name]["execs"] = "1\nbranchbox_evil 999"
        snap["branches"][name]["wall_seconds"] = float("inf")
        snap["branches"][name]["timeline"] = [
            {"label": "l", "point": "p", "code": "<svg onload=alert(1)>",
             "committed": True, "rolled_back": False, "error": False}]
        page = dashboard_html(snap)  # must not crash or inject
        self.assertNotIn("<svg onload", page)
        text = prometheus(snap)
        self.assertNotIn("branchbox_evil", text)
        self.assertNotIn("inf", text)


class ServerGuardTest(unittest.TestCase):
    def setUp(self):
        _, self.box, _, _ = make()
        self.srv = make_server(self.box, token="t" * 20)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, method, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, body

    def test_non_ascii_auth_is_401_not_crash(self):
        status, _ = self.req("GET", "/healthz",
                             {"Authorization": "Bearer é" * 12})
        self.assertEqual(status, 401)
        status, _ = self.req("GET", "/healthz",
                             {"Authorization": "Bearer " + "t" * 20})
        self.assertEqual(status, 200)

    def test_bad_last_event_id_is_400_not_500(self):
        auth = {"Authorization": "Bearer " + "t" * 20}
        for bad in ("²", "9" * 5000, "1_0", "-1"):
            status, _ = self.req("GET", "/api/events/stream?once=1",
                                 {**auth, "Last-Event-ID": bad})
            self.assertEqual(status, 400, bad)

    def test_readonly_methods_require_auth(self):
        status, _ = self.req("POST", "/api/branches")
        self.assertEqual(status, 401)
        status, _ = self.req("POST", "/api/branches",
                             {"Authorization": "Bearer " + "t" * 20})
        self.assertEqual(status, 405)

    def test_make_server_validation(self):
        with self.assertRaises(ValueError):
            make_server(self.box, port=70000)
        with self.assertRaises(ValueError):
            make_server(self.box, port="8765")
        with self.assertRaises(ValueError):
            make_server(self.box, token="has space in token value")


class EgressAndInputTest(unittest.TestCase):
    def test_raw_allow_without_deny_catchall_rejected(self):
        with self.assertRaises(ValueError):
            normalize_egress([{"action": "allow", "to": "203.0.113.0/24",
                               "ports": [443]}])
        with self.assertRaises(ValueError):  # v4 closed, v6 still open
            normalize_egress([
                {"action": "allow", "to": "203.0.113.0/24", "ports": [443]},
                {"action": "deny", "to": "0.0.0.0/0",
                 "ports": [{"from": 1, "to": 65535}]}])
        label, rules = normalize_egress([
            {"action": "allow", "to": "203.0.113.0/24", "ports": [443]},
            {"action": "deny", "to": "0.0.0.0/0",
             "ports": [{"from": 1, "to": 65535}]},
            {"action": "deny", "to": "::/0",
             "ports": [{"from": 1, "to": 65535}]}])
        self.assertEqual(label, "custom")
        # deny-only raw list stays legal (explicit open-minus)
        label, _ = normalize_egress(
            [{"action": "deny", "to": "10.0.0.0/8", "ports": [443]}])
        self.assertEqual(label, "custom")

    def test_exec_input_int_rejected_not_zero_bytes(self):
        _, box, _, branch = make()
        with self.assertRaises(ValueError):
            box.run(branch, ["true"], input=5)
        with self.assertRaises(ValueError):
            box.client.machine.fs.write(branch.machine, "/tmp/x", 5)

    def test_endpoint_malformed_is_virtax_error(self):
        for ep in ("example.com:²", "[::1]:²", "example.com:" + "9" * 5000,
                   123, None, ""):
            with self.assertRaises(VirtaxError, msg=repr(ep)):
                parse_endpoint(ep)

    def test_hibernate_idle_inf_rejected(self):
        _, box, _, _ = make()
        with self.assertRaises(ValueError):
            box.hibernate_idle(float("inf"))


class EventRaceTest(unittest.TestCase):
    def test_parallel_run_all_event_seqs_unique(self):
        control = InMemoryControl(exec_handler=handler)
        box = Branchbox(connect(transport=control))
        sandbox = box.sandbox(IMG, command=["sleep", "infinity"])
        branches = box.fork(box.checkpoint(sandbox), 8)
        for _ in range(5):
            box.run_all(branches, [["true"]] * 8, parallel=True)
        seqs = [e["seq"] for e in box.events(limit=1000)]
        self.assertEqual(len(seqs), len(set(seqs)))
        self.assertEqual(seqs, sorted(seqs))


class CliStateTest(unittest.TestCase):
    def test_state_persists_timeline_egress_network(self):
        with tempfile.TemporaryDirectory() as d:
            state = str(Path(d) / "s.json")
            self.assertEqual(cli_main(
                ["--fake", "branch", "--state", state, "--branches", "1",
                 "--egress", "allowlist", "--allow", "203.0.113.0/24"]), 0)
            saved = json.loads(Path(state).read_text())
            branch = saved["branches"]["branch-0"]
            self.assertIn("timeline", branch)
            self.assertIsInstance(branch["egress_value"], list)
            self.assertTrue(branch["network_id"])
            self.assertTrue(branch["own_network"])

    def test_malformed_state_field_types_clean_exit(self):
        with tempfile.TemporaryDirectory() as d:
            state = Path(d) / "bad.json"
            state.write_text(json.dumps(
                {"fake": True, "branches": {"b": {
                    "machine_id": "m", "point_id": "p",
                    "expires_at": "soon", "execs": "many"}}}))
            with self.assertRaises(SystemExit):
                cli_main(["--fake", "meter", "--state", str(state)])

    def test_partial_failure_still_saves_state(self):
        with tempfile.TemporaryDirectory() as d:
            state = str(Path(d) / "s.json")
            self.assertEqual(cli_main(
                ["--fake", "branch", "--state", state, "--branches", "2"]), 0)
            # keep with a bad winner fails, but state must be rewritten
            # from the restored box (not left stale) and stay loadable
            self.assertEqual(cli_main(
                ["--fake", "keep", "nope", "--state", state]), 2)
            self.assertEqual(cli_main(
                ["--fake", "meter", "--state", state]), 0)


if __name__ == "__main__":
    unittest.main()
