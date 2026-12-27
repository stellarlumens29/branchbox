"""Edge-case tests: egress validation forms, pure diff logic, partial
failure cleanup (fork / keep_winner / rollback), metering byte counts,
CLI state-file guards, async failure paths. Fake-only, no cluster."""
import asyncio
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from branchbox import Branchbox, normalize_egress
from branchbox.cli import main as cli_main
from branchbox.core import Branch, FileFingerprint, compute_diff
from virtax import aconnect, connect
from virtax.models import Machine, Point
from virtax.testing import AsyncFakeTransport, InMemoryControl


class FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def make_box(handler=None):
    control = InMemoryControl(exec_handler=handler)
    box = Branchbox(connect(transport=control), clock=FakeClock())
    sandbox = box.sandbox("docker.io/library/python:3.12-slim",
                          command=["sleep", "infinity"])
    return control, box, sandbox


class EgressFormsTest(unittest.TestCase):
    def test_dict_entry_with_protocol_and_range(self):
        label, rules = normalize_egress("allowlist", allow=[
            {"to": "10.0.0.0/8", "ports": [(8000, 8100), 443],
             "protocol": "udp"}])
        self.assertEqual(label, "allowlist")
        self.assertEqual(rules[0]["ports"], [{"from": 8000, "to": 8100}, 443])
        self.assertEqual(rules[0]["protocol"], "udp")

    def test_dict_entry_defaults_to_443(self):
        _, rules = normalize_egress("allowlist",
                                    allow=[{"to": "192.0.2.0/24"}])
        self.assertEqual(rules[0]["ports"], [443])
        self.assertNotIn("protocol", rules[0])

    def test_deny_rule_rejected_in_allowlist(self):
        with self.assertRaises(ValueError):
            normalize_egress("allowlist", allow=[
                {"to": "10.0.0.0/8", "action": "deny"}])

    def test_bad_port_range_and_protocol_rejected(self):
        for allow in ([("10.0.0.0/8", [(9000, 8000)])],
                      [("10.0.0.0/8", [65536])],
                      [{"to": "10.0.0.0/8", "protocol": "icmp"}],
                      [12345]):
            with self.assertRaises(ValueError):
                normalize_egress("allowlist", allow=allow)

    def test_raw_rules_and_bool_passthrough(self):
        raw = [{"action": "deny", "to": "0.0.0.0/0"}]
        self.assertEqual(normalize_egress(raw), ("custom", [{"action":"deny","to":"0.0.0.0/0","ports":[{"from":1,"to":65535}]}]))
        self.assertEqual(normalize_egress(True), ("open", True))


class ComputeDiffTest(unittest.TestCase):
    def fp(self, path, **kw):
        return FileFingerprint(path, **kw)

    def test_identical_and_summary(self):
        snap = {"/w/a": self.fp("/w/a", size=3, sha256="x")}
        diff = compute_diff("a", snap, "b", dict(snap), "/w")
        self.assertTrue(diff.identical)
        self.assertEqual(diff.unchanged, 1)
        self.assertIn("+0 -0 ~0 =1", diff.summary())
        self.assertTrue(diff.to_dict()["identical"])

    def test_truncated_same_size_is_unknown_not_changed(self):
        left = {"/w/big": self.fp("/w/big", size=10, truncated=True)}
        right = {"/w/big": self.fp("/w/big", size=10, truncated=True)}
        diff = compute_diff("a", left, "b", right, "/w")
        self.assertEqual(diff.unknown, ["/w/big"])
        # unknown content was never compared: not identical
        self.assertFalse(diff.identical)

    def test_type_change_counts_as_changed(self):
        left = {"/w/x": self.fp("/w/x", type="file", size=4, sha256="t")}
        right = {"/w/x": self.fp("/w/x", type="symlink", size=4, sha256="t")}
        diff = compute_diff("a", left, "b", right, "/w")
        self.assertEqual(diff.changed, ["/w/x"])


class BranchTtlTest(unittest.TestCase):
    def test_ttl_left_clamps_at_zero(self):
        branch = Branch("b", Machine(id="m"), Point(id="p"),
                        expires_at=100.0)
        self.assertFalse(branch.expired(99.0))
        self.assertTrue(branch.expired(100.0))
        self.assertEqual(branch.ttl_left(150.0), 0.0)
        self.assertIsNone(Branch("c", Machine(id="m"),
                                 Point(id="p")).ttl_left(0.0))


class ForkFailureTest(unittest.TestCase):
    def test_fork_rejects_bad_count_and_egresses(self):
        _, box, sandbox = make_box()
        point = box.checkpoint(sandbox)
        with self.assertRaises(ValueError):
            box.fork(point, 0)
        with self.assertRaises(ValueError):
            box.fork(point, 2, egresses=["off"])

    def test_partial_fork_failure_discards_made_branches(self):
        _, box, sandbox = make_box()
        point = box.checkpoint(sandbox)
        real_create = box.client.machine.create
        calls = {"n": 0}

        def flaky(*a, **kw):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("boom on second branch")
            return real_create(*a, **kw)

        with mock.patch.object(box.client.machine, "create", flaky):
            with self.assertRaises(RuntimeError):
                box.fork(point, 3)
        self.assertEqual(box.branches, {})

    def test_get_missing_branch_lists_known(self):
        _, box, sandbox = make_box()
        box.fork(box.checkpoint(sandbox), 1)
        with self.assertRaises(KeyError) as ctx:
            box.get("nope")
        self.assertIn("branch-0", str(ctx.exception))


class KeepWinnerFailureTest(unittest.TestCase):
    def test_keep_winner_reports_all_failures_and_keeps_registered(self):
        _, box, sandbox = make_box()
        branches = box.fork(box.checkpoint(sandbox), 3)
        with mock.patch.object(box.client.machine, "remove",
                               side_effect=RuntimeError("stuck")):
            with self.assertRaises(RuntimeError) as ctx:
                box.keep_winner(branches[0])
        self.assertIn("branch-1", str(ctx.exception))
        self.assertIn("branch-2", str(ctx.exception))
        self.assertEqual(sorted(box.branches),
                         ["branch-0", "branch-1", "branch-2"])
        self.assertIsNone(branches[0].expires_at)


class RollbackFailureTest(unittest.TestCase):
    def test_failed_rollback_leaves_old_branch_untouched(self):
        _, box, sandbox = make_box()
        point = box.checkpoint(sandbox)
        old = box.fork(point, 1)[0]
        with mock.patch.object(box.client.machine, "create",
                               side_effect=RuntimeError("no capacity")):
            with self.assertRaises(RuntimeError):
                box.rollback(point, replace=old)
        self.assertIs(box.branches[old.name], old)


class MeterBytesTest(unittest.TestCase):
    def test_input_bytes_str_and_bytes(self):
        _, box, sandbox = make_box(
            handler=lambda mid, cmd, stdin: (0, b"out", b"err"))
        branch = box.fork(box.checkpoint(sandbox), 1)[0]
        box.run(branch, ["cat"], input="héllo")     # 6 utf-8 bytes
        box.run(branch, ["cat"], input=b"12345")    # 5 bytes
        meter = box.meter()[branch.name]
        self.assertEqual(meter["input_bytes"], 11)
        self.assertEqual(meter["output_bytes"], 12)
        self.assertEqual(meter["execs"], 2)
        self.assertEqual(meter["last_code"], 0)


class CliStateGuardTest(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = cli_main(argv)
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
                err.write(str(exc.code))
        return code, out.getvalue() + err.getvalue()

    def test_missing_state_file_is_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, text = self.run_cli(
                ["meter", "--fake", "--state", f"{tmp}/nope.json"])
        self.assertIn("no state file", text)
        self.assertNotEqual(code, 0)

    def test_fake_real_state_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "s.json"
            state.write_text(json.dumps(
                {"version": 1, "fake": False, "branches": {},
                 "fake_control": None}))
            code, text = self.run_cli(
                ["meter", "--fake", "--state", str(state)])
        self.assertIn("matching flags", text)
        self.assertNotEqual(code, 0)

    def test_run_without_command_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = f"{tmp}/s.json"
            code, _ = self.run_cli(
                ["branch", "--fake", "--branches", "1", "--state", state])
            self.assertEqual(code, 0)
            code, text = self.run_cli(
                ["run", "--fake", "--state", state])
        self.assertIn("run needs a command", text)
        self.assertNotEqual(code, 0)


class AsyncFailureTest(unittest.IsolatedAsyncioTestCase):
    async def make_async_box(self):
        control = InMemoryControl()
        client = aconnect(transport=AsyncFakeTransport(control))
        from branchbox import AsyncBranchbox
        box = AsyncBranchbox(client, clock=FakeClock())
        sandbox = await box.sandbox("docker.io/library/python:3.12-slim",
                                    command=["sleep", "infinity"])
        return box, sandbox

    async def test_async_fork_rejects_bad_args(self):
        box, sandbox = await self.make_async_box()
        point = await box.checkpoint(sandbox)
        with self.assertRaises(ValueError):
            await box.fork(point, 0)
        with self.assertRaises(ValueError):
            await box.fork(point, 2, egresses=["off"])

    async def test_async_run_all_return_exceptions(self):
        box, sandbox = await self.make_async_box()
        branches = await box.fork(await box.checkpoint(sandbox), 2,
                                  ttl=10)
        box.clock.now += 11                      # both expired
        results = await box.run_all(branches, [["true"], ["true"]],
                                    return_exceptions=True)
        from branchbox import BranchExpired
        self.assertTrue(all(isinstance(r, BranchExpired) for r in results))
        reaped = await box.reap_expired()
        self.assertEqual(sorted(reaped), ["branch-0", "branch-1"])


class AllowlistHardeningTest(unittest.TestCase):
    """An allowlist must never silently mean "everything out"."""

    def test_catch_all_cidr_rejected(self):
        for cidr in ("0.0.0.0/0", "::/0"):
            with self.subTest(cidr=cidr):
                with self.assertRaises(ValueError):
                    normalize_egress("allowlist", allow=[cidr])

    def test_raw_allow_catch_all_rejected_deny_allowed(self):
        with self.assertRaises(ValueError):
            normalize_egress([{"action": "allow", "to": "0.0.0.0/0"}])
        label, rules = normalize_egress(
            [{"action": "deny", "to": "0.0.0.0/0"}])
        self.assertEqual(label, "custom")

    def test_host_bits_canonicalised_to_network(self):
        _, rules = normalize_egress("allowlist",
                                    allow=["203.0.113.10/24"])
        self.assertEqual(rules[0]["to"], "203.0.113.0/24")


class ReviewGateCoreTest(unittest.TestCase):
    def seeded(self):
        control, box, sandbox = make_box()
        fs = box.client.machine.fs
        fs.mkdir(sandbox, "/workspace")
        fs.write(sandbox, "/workspace/task.txt", b"task\n")
        point = box.checkpoint(sandbox)
        clean, attempt = box.fork(point, 2)
        return box, clean, attempt

    def test_keep_approved_happy_path(self):
        box, clean, attempt = self.seeded()
        box.client.machine.fs.write(attempt.machine,
                                    "/workspace/result.txt", b"done\n")
        review = box.review(clean, attempt)
        self.assertEqual(review.diff["added"], ["/workspace/result.txt"])
        kept = box.keep_approved(attempt, review, approved_by="stellar")
        self.assertIs(kept, attempt)
        self.assertEqual(sorted(box.branches), [attempt.name])

    def test_keep_approved_rejects_anonymous_and_wrong_branch(self):
        box, clean, attempt = self.seeded()
        review = box.review(clean, attempt)
        with self.assertRaises(ValueError):
            box.keep_approved(attempt, review, approved_by="  ")
        with self.assertRaises(ValueError):
            box.keep_approved(clean, review, approved_by="stellar")

    def test_keep_approved_rejects_change_after_review(self):
        box, clean, attempt = self.seeded()
        fs = box.client.machine.fs
        fs.write(attempt.machine, "/workspace/result.txt", b"honest\n")
        review = box.review(clean, attempt)
        fs.write(attempt.machine, "/workspace/result.txt", b"swapped\n")
        with self.assertRaises(RuntimeError):
            box.keep_approved(attempt, review, approved_by="stellar")
        # Nothing was kept or discarded by the refused approval.
        self.assertEqual(sorted(box.branches),
                         sorted([clean.name, attempt.name]))


if __name__ == "__main__":
    unittest.main()
