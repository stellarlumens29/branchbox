"""Branchbox hardening tests: egress presets, TTL, diff, metering,
keep/rollback correctness, async fan-out, CLI --fake subcommands.
All against the in-memory fake; nothing here touches a real cluster."""
import asyncio
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from branchbox import (AsyncBranchbox, Branchbox, BranchExpired,
                       normalize_egress)
from branchbox.cli import main as cli_main
from virtax import aconnect, connect
from virtax.testing import AsyncFakeTransport, InMemoryControl


class FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def make_box(clock=None, handler=None):
    control = InMemoryControl(exec_handler=handler)
    box = Branchbox(connect(transport=control), clock=clock or FakeClock())
    sandbox = box.sandbox("docker.io/library/python:3.12-slim",
                          command=["sleep", "infinity"])
    return control, box, sandbox


def egress_of(control, machine_id):
    wire = control.machines[machine_id]
    for device in wire["shape"]["devices"]:
        if device.get("net"):
            return device["net"].get("egress")
    return None


class EgressPresetTest(unittest.TestCase):
    def test_normalize_presets(self):
        self.assertEqual(normalize_egress("off"), ("off", False))
        self.assertEqual(normalize_egress("open"), ("open", True))
        self.assertEqual(normalize_egress(False), ("off", False))
        label, rules = normalize_egress(
            "allowlist", allow=["203.0.113.0/24", ("10.0.0.0/8", [53],
                                                      )])
        self.assertEqual(label, "allowlist")
        self.assertEqual(rules[0], {"action": "allow", "to": "203.0.113.0/24",
                                    "ports": [443], "protocol": "tcp"})
        self.assertEqual(rules[1]["ports"], [53])

    def test_normalize_rejects_bad_input(self):
        for bad in (lambda: normalize_egress("allowlist"),
                    lambda: normalize_egress("allowlist", allow=["nope"]),
                    lambda: normalize_egress("allowlist",
                                             allow=[("10.0.0.0/8", [0])]),
                    lambda: normalize_egress("sideways")):
            with self.assertRaises(ValueError):
                bad()

    def test_per_branch_egress_reaches_wire(self):
        control, box, sandbox = make_box()
        point = box.checkpoint(sandbox)
        branches = box.fork(point, 3, egresses=["off", "open", "allowlist"],
                            allow=["203.0.113.0/24"])
        self.assertEqual([b.egress for b in branches],
                         ["off", "open", "allowlist"])
        self.assertEqual(egress_of(control, branches[0].machine.id),
                         {"everything": False})
        self.assertEqual(egress_of(control, branches[1].machine.id),
                         {"everything": True})
        wire = egress_of(control, branches[2].machine.id)
        rule = wire["rules"]["rules"][0]
        self.assertEqual(rule["action"], "ACTION_ALLOW")
        self.assertEqual(rule["to"], "203.0.113.0/24")
        self.assertEqual(rule["ports"], [{"port": 443}])

    def test_set_egress_live(self):
        control, box, sandbox = make_box()
        branch = box.fork(box.checkpoint(sandbox), 1)[0]
        box.set_egress(branch, "allowlist", allow=[("192.0.2.0/24", [8443])])
        self.assertEqual(branch.egress, "allowlist")
        rule = egress_of(control, branch.machine.id)["rules"]["rules"][0]
        self.assertEqual(rule["ports"], [{"port": 8443}])


class TtlTest(unittest.TestCase):
    def test_ttl_reap_and_expired_run(self):
        clock = FakeClock()
        control, box, sandbox = make_box(clock)
        point = box.checkpoint(sandbox)
        short, long = box.fork(point, 2, ttl=60)
        clock.advance(59)
        self.assertEqual(box.reap_expired(), [])
        clock.advance(2)
        with self.assertRaises(BranchExpired):
            box.run(short, ["true"])
        # both were forked with the same ttl, so both reap
        self.assertEqual(sorted(box.reap_expired()),
                         ["branch-0", "branch-1"])
        self.assertEqual(box.branches, {})
        self.assertNotIn(short.machine.id, control.machines)

    def test_default_ttl_and_keep_winner_clears_ttl(self):
        clock = FakeClock()
        control = InMemoryControl()
        box = Branchbox(connect(transport=control), clock=clock,
                        default_ttl=30)
        sandbox = box.sandbox("docker.io/library/alpine:3.20")
        branches = box.fork(box.checkpoint(sandbox), 2)
        self.assertTrue(all(b.expires_at == 1030.0 for b in branches))
        box.keep_winner(branches[0])
        self.assertIsNone(branches[0].expires_at)
        clock.advance(3600)
        self.assertEqual(box.reap_expired(), [])
        box.run(branches[0], ["true"])          # kept winner still runs


class DiffTest(unittest.TestCase):
    def test_diff_added_removed_changed(self):
        control, box, sandbox = make_box()
        client = box.client
        client.machine.fs.mkdir(sandbox, "/workspace")
        client.machine.fs.write(sandbox, "/workspace/task.txt", "same\n")
        client.machine.fs.write(sandbox, "/workspace/fix.py", "v1\n")
        point = box.checkpoint(sandbox)
        a, b = box.fork(point, 2)
        # branch a changes fix.py; branch b adds a file, removes task.txt
        client.machine.fs.write(a.machine, "/workspace/fix.py", "v2-a\n")
        client.machine.fs.write(b.machine, "/workspace/extra.log", "hi\n")
        client.machine.fs.remove(b.machine, "/workspace/task.txt")
        diff = box.diff(a, b, root="/workspace")
        self.assertEqual(diff.added, ["/workspace/extra.log"])
        self.assertEqual(diff.removed, ["/workspace/task.txt"])
        self.assertEqual(diff.changed, ["/workspace/fix.py"])
        self.assertFalse(diff.identical)
        self.assertTrue(box.diff(a, a, root="/workspace").identical)

    def test_snapshot_truncated_and_max_files(self):
        control, box, sandbox = make_box()
        client = box.client
        client.machine.fs.mkdir(sandbox, "/w")
        client.machine.fs.write(sandbox, "/w/big.bin", b"x" * 100)
        branch = box.fork(box.checkpoint(sandbox), 1)[0]
        snap = box.snapshot(branch, "/w", max_hash_bytes=10)
        self.assertTrue(snap["/w/big.bin"].truncated)
        self.assertIsNone(snap["/w/big.bin"].sha256)
        with self.assertRaises(ValueError):
            box.snapshot(branch, "/w", max_files=0)


class MeteringTest(unittest.TestCase):
    def test_meter_summary_counts(self):
        clock = FakeClock()

        def handler(machine_id, command, stdin):
            clock.advance(0.5)
            return 0, b"out!", b"err"

        control, box, sandbox = make_box(clock, handler)
        branches = box.fork(box.checkpoint(sandbox), 2)
        box.run(branches[0], ["go"], input="hello")
        box.run_all(branches, [["a"], ["b"]])
        summary = box.meter_summary()
        self.assertEqual(summary["branch_count"], 2)
        self.assertEqual(summary["execs"], 3)
        self.assertEqual(summary["input_bytes"], 5)
        self.assertEqual(summary["output_bytes"], 3 * 7)
        self.assertAlmostEqual(summary["wall_seconds"], 1.5)
        self.assertEqual(summary["branches"]["branch-0"]["last_code"], 0)
        self.assertIn("not cluster billing", summary["note"])


class LifecycleTest(unittest.TestCase):
    def test_keep_winner_rejects_unknown_and_is_idempotent_discard(self):
        control, box, sandbox = make_box()
        branches = box.fork(box.checkpoint(sandbox), 2)
        box.discard(branches[1])
        self.assertFalse(box.discard(branches[1]))     # no-op, no raise
        with self.assertRaises(ValueError):
            box.keep_winner(branches[1])                # already discarded
        box.keep_winner(branches[0])
        self.assertEqual(list(box.branches), ["branch-0"])

    def test_rollback_replace_discards_old_after_new_runs(self):
        control, box, sandbox = make_box()
        point = box.checkpoint(sandbox)
        old = box.fork(point, 1)[0]
        fresh = box.rollback(point, replace=old)
        self.assertNotEqual(fresh.machine.id, old.machine.id)
        self.assertNotIn(old.name, box.branches)
        self.assertIn(fresh.name, box.branches)
        self.assertEqual(fresh.machine.phase, "running")

    def test_fork_name_collision_gets_unique_names(self):
        control, box, sandbox = make_box()
        point = box.checkpoint(sandbox)
        first = box.fork(point, 1)
        second = box.fork(point, 1)
        self.assertEqual(first[0].name, "branch-0")
        self.assertEqual(second[0].name, "branch-0-2")
        self.assertEqual(len(box.branches), 2)

    def test_run_all_strict_length_and_parallel(self):
        control, box, sandbox = make_box()
        branches = box.fork(box.checkpoint(sandbox), 3)
        with self.assertRaises(ValueError):
            box.run_all(branches, [["only-one"]])
        results = box.run_all(branches, [["a"], ["b"], ["c"]], parallel=True)
        self.assertEqual([r.text.strip() for r in results], ["a", "b", "c"])


class AsyncFanOutTest(unittest.IsolatedAsyncioTestCase):
    async def test_async_fork_run_all_diff_keep(self):
        control = InMemoryControl()
        box = AsyncBranchbox(aconnect(transport=AsyncFakeTransport(control)),
                             clock=FakeClock())
        sandbox = await box.sandbox("docker.io/library/python:3.12-slim",
                                    command=["sleep", "infinity"])
        await box.client.machine.fs.write(sandbox, "/workspace/task.txt",
                                          "same\n")
        point = await box.checkpoint(sandbox)
        branches = await box.fork(
            point, 3, egresses=["off", "open", "allowlist"],
            allow=["203.0.113.0/24"], ttl=600)
        self.assertEqual(len({b.machine.id for b in branches}), 3)
        results = await box.run_all(branches, [["fix-a"], ["fix-b"], ["fix-c"]])
        self.assertEqual([r.text.strip() for r in results],
                         ["fix-a", "fix-b", "fix-c"])
        await box.client.machine.fs.write(branches[1].machine,
                                          "/workspace/task.txt", "changed\n")
        diff = await box.diff(branches[0], branches[1], root="/workspace")
        self.assertEqual(diff.changed, ["/workspace/task.txt"])
        summary = box.meter_summary()
        self.assertEqual(summary["execs"], 3)
        await box.keep_winner(branches[1])
        self.assertEqual(list(box.branches), ["branch-1"])
        rolled = await box.rollback(point, replace=branches[1])
        self.assertEqual(list(box.branches), [rolled.name])

    async def test_async_run_all_is_concurrent(self):
        # Exec handler blocks on a barrier: sequential fan-out would hang,
        # concurrent fan-out releases. Sync fake handler runs inline, so
        # concurrency is proven by interleaved start/finish records via a
        # transport wrapper that yields control between calls.
        control = InMemoryControl()
        inner = AsyncFakeTransport(control)
        order = []

        class YieldingTransport:
            calls = inner.calls

            async def unary(self, service, method, request):
                order.append(("start", service, method))
                await asyncio.sleep(0)
                result = await inner.unary(service, method, request)
                order.append(("end", service, method))
                return result

            def server_stream(self, service, method, request):
                return inner.server_stream(service, method, request)

            def bidi(self, service, method, requests):
                async def gen():
                    order.append(("start", service, method))
                    await asyncio.sleep(0)
                    async for item in inner.bidi(service, method, requests):
                        yield item
                    order.append(("end", service, method))
                return gen()

            async def close(self):
                pass

        box = AsyncBranchbox(aconnect(transport=YieldingTransport()))
        sandbox = await box.sandbox("docker.io/library/alpine:3.20")
        branches = await box.fork(await box.checkpoint(sandbox), 3)
        order.clear()
        await box.run_all(branches, [["a"], ["b"], ["c"]])
        starts = [i for i, e in enumerate(order) if e == ("start", "Inside", "Exec")]
        ends = [i for i, e in enumerate(order) if e == ("end", "Inside", "Exec")]
        self.assertEqual(len(starts), 3)
        self.assertLess(max(starts), min(ends),
                        "all execs started before any finished: fan-out")

    async def test_async_ttl_reap(self):
        clock = FakeClock()
        box = AsyncBranchbox(
            aconnect(transport=AsyncFakeTransport(InMemoryControl())),
            clock=clock)
        sandbox = await box.sandbox("docker.io/library/alpine:3.20")
        await box.fork(await box.checkpoint(sandbox), 2, ttl=10)
        clock.advance(11)
        self.assertEqual(sorted(await box.reap_expired()),
                         ["branch-0", "branch-1"])


class CliFakeTest(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_demo_fake_labelled(self):
        code, out, _ = self.run_cli(["--fake", "demo", "--branches", "3"])
        self.assertEqual(code, 0)
        self.assertIn("FAKE MODE", out)
        self.assertIn("NOT a virtax cluster", out)
        self.assertIn("winner branch-1 kept", out)
        self.assertIn("hibernated while deciding", out)
        self.assertIn("diff branch-0 -> branch-1", out)

    def test_branch_run_diff_keep_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            code, out, _ = self.run_cli(
                ["--fake", "branch", "--state", state, "--branches", "2"])
            self.assertEqual(code, 0, out)
            saved = json.loads(Path(state).read_text())
            self.assertTrue(saved["fake"])
            self.assertEqual(sorted(saved["branches"]),
                             ["branch-0", "branch-1"])

            code, out, _ = self.run_cli(
                ["run", "--fake", "--state", state, "--", "python3", "-V"])
            self.assertEqual(code, 0, out)
            self.assertIn("run branch-0 code=0", out)

            code, out, _ = self.run_cli(
                ["--fake", "diff", "--state", state, "branch-0", "branch-1"])
            self.assertEqual(code, 0, out)
            self.assertIn('"identical": true', out)

            code, out, _ = self.run_cli(
                ["--fake", "meter", "--state", state])
            self.assertEqual(code, 0, out)
            self.assertIn('"execs": 2', out)

            code, out, _ = self.run_cli(
                ["--fake", "keep", "--state", state, "branch-1"])
            self.assertEqual(code, 0, out)
            self.assertIn("winner branch-1 kept", out)
            saved = json.loads(Path(state).read_text())
            self.assertEqual(list(saved["branches"]), ["branch-1"])

    def test_state_mode_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            self.run_cli(["--fake", "branch", "--state", state])
            with self.assertRaises(SystemExit):
                self.run_cli(["meter", "--state", state])   # real vs fake


if __name__ == "__main__":
    unittest.main()
