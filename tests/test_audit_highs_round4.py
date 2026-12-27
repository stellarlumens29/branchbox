"""Round-4 high/critical audit regressions.

Ingress publish fail-open, eBPF split catch-all + forged verifier
source, evidence non-dict crash, egress bounded/scoped inputs,
fork name-reservation race, snapshot wake-before-validate, CLI
state duplicate machine/network ids, sweep list hardening.
"""
import asyncio
import importlib.util
import json
import sys
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from branchbox import (Branchbox, compile_ebpf_egress,  # noqa: E402
                       ebpf_load_evidence, normalize_egress,
                       postgres_fork_evidence, verify_ebpf_source)
from branchbox.systems import IngressRouter, WarmPool  # noqa: E402
from virtax import aconnect, connect  # noqa: E402
from virtax.testing import AsyncFakeTransport, InMemoryControl  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "cleanup_leaked_assets_r4",
    ROOT / "examples" / "cleanup_leaked_assets.py")
sweep_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep_mod)


def fake_box():
    control = InMemoryControl()
    client = connect(transport=control)
    return client, Branchbox(client), control


class IngressPublishGateTest(unittest.TestCase):
    def setUp(self):
        self.c = connect(transport=InMemoryControl())
        image = self.c.image.oci("docker.io/library/alpine:3.20")
        self.machine = self.c.machine.create(
            from_=image, wait=True, timeout=5)

    def test_allocate_create_publish_requires_from(self):
        # allow() refused absent from_ while allocate/create with
        # a target published to everyone silently.
        with self.assertRaises(ValueError):
            self.c.port.allocate(
                range="ports", protocol="tcp",
                to={"machine": self.machine, "net": "main", "port": 80})
        with self.assertRaises(ValueError):
            self.c.gateway.create(range="ports", to=self.machine)
        with self.assertRaises(ValueError):
            self.c.host.create(
                hostname="app.example.com",
                to={"machine": self.machine, "port": 443})
        # Reserving without a target stays legal; everyone stated
        # out loud stays legal.
        port = self.c.port.allocate(range="ports", protocol="tcp")
        self.assertIsNone(port.to)
        pub = self.c.port.allocate(
            range="ports", protocol="tcp",
            from_=["0.0.0.0/0", "::/0"],
            to={"machine": self.machine, "net": "main", "port": 80})
        self.assertEqual(pub.from_, ["0.0.0.0/0", "::/0"])

    def test_point_publish_requires_from_or_existing_restriction(self):
        port = self.c.port.allocate(range="ports", protocol="tcp")
        target = {"machine": self.machine, "net": "main", "port": 80}
        with self.assertRaises(ValueError):
            self.c.port.point(port, target)
        pointed = self.c.port.point(
            port, target, from_=["192.0.2.0/24"])
        self.assertEqual(pointed.from_, ["192.0.2.0/24"])
        # Existing restriction read back: point without from_ ok.
        port2 = self.c.port.allocate(
            range="ports", protocol="tcp", from_=["10.0.0.0/8"])
        self.assertIsNotNone(self.c.port.point(port2, target).to)
        # Unpointing never needs from_.
        self.assertIsNone(self.c.port.point(port2, None).to)

    def test_async_publish_gate(self):
        async def run():
            c = aconnect(transport=AsyncFakeTransport(InMemoryControl()))
            image = await c.image.oci("docker.io/library/alpine:3.20")
            machine = await c.machine.create(
                from_=image, wait=True, timeout=5)
            with self.assertRaises(ValueError):
                await c.port.allocate(
                    range="ports", protocol="tcp",
                    to={"machine": machine, "net": "main", "port": 80})
            with self.assertRaises(ValueError):
                await c.gateway.create(range="ports", to=machine)
            port = await c.port.allocate(range="ports", protocol="tcp")
            with self.assertRaises(ValueError):
                await c.port.point(
                    port, {"machine": machine, "net": "main",
                           "port": 80})
        asyncio.run(run())


class EbpfAuditTest(unittest.TestCase):
    def test_split_catchall_refused(self):
        with self.assertRaises(ValueError):
            compile_ebpf_egress(
                [("0.0.0.0/1", 443), ("128.0.0.0/1", 443)])
        with self.assertRaises(ValueError):
            compile_ebpf_egress(
                [("0.0.0.0/2", 80), ("64.0.0.0/2", 443),
                 ("128.0.0.0/2", 53, "udp"), ("192.0.0.0/2", 22)])

    def test_unbounded_allow_refused_during_iteration(self):
        consumed = [0]

        def gen():
            while True:
                consumed[0] += 1
                yield ("203.0.113.0/24", 443)
        with self.assertRaises(ValueError):
            compile_ebpf_egress(gen())
        self.assertLessEqual(consumed[0], 1025)

    def test_forged_allow_all_source_fails_verifier(self):
        src = compile_ebpf_egress([("93.184.216.0/24", 443)])
        self.assertTrue(verify_ebpf_source(src)["passed"])
        forged = src.replace(
            "    if (proto == 6",
            "    return TC_ACT_OK; /* allow all */\n    if (proto == 6")
        self.assertFalse(verify_ebpf_source(forged)["passed"])
        self.assertFalse(verify_ebpf_source(None)["passed"])
        self.assertFalse(verify_ebpf_source(123)["passed"])

    def test_evidence_non_dict_fails_closed_not_crash(self):
        src = compile_ebpf_egress([("93.184.216.0/24", 443)])
        for bad in (None, [], "x", 7):
            self.assertFalse(postgres_fork_evidence(bad)["passed"])
            self.assertFalse(
                ebpf_load_evidence(bad, src)["passed"])
        self.assertFalse(ebpf_load_evidence({}, None)["passed"])


class EgressBoundsTest(unittest.TestCase):
    def test_scoped_ipv6_refused_before_wire(self):
        with self.assertRaises(ValueError):
            normalize_egress(
                "allowlist", allow=["fe80::1%eth0/128"])
        with self.assertRaises(ValueError):
            normalize_egress([{"action": "deny",
                               "to": "fe80::1%eth0/128",
                               "ports": [443]}])

    def test_ports_and_allow_bounded_during_iteration(self):
        with self.assertRaises(ValueError):
            normalize_egress(
                "allowlist",
                allow=[("203.0.113.0/24", [443] * 2000)])
        consumed = [0]

        def gen():
            while True:
                consumed[0] += 1
                yield "203.0.113.0/24"
        with self.assertRaises(ValueError):
            normalize_egress("allowlist", allow=gen())
        self.assertLessEqual(consumed[0], 1025)


class RegistryRaceTest(unittest.TestCase):
    def test_concurrent_forks_same_prefix_unique_names(self):
        client, box, _ = fake_box()
        sandbox = box.sandbox(
            "docker.io/library/python:3.12-slim",
            command=["sleep", "infinity"])
        point = box.checkpoint(sandbox)
        results, errors = [], []

        def work():
            try:
                results.extend(box.fork(point, 2, prefix="race"))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
        threads = [threading.Thread(target=work) for _ in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(errors, [])
        names = [b.name for b in results]
        self.assertEqual(len(names), 8)
        self.assertEqual(len(set(names)), 8)
        self.assertEqual(set(names), set(box.branches))

    def test_concurrent_discard_one_winner(self):
        client, box, _ = fake_box()
        sandbox = box.sandbox(
            "docker.io/library/python:3.12-slim",
            command=["sleep", "infinity"])
        point = box.checkpoint(sandbox)
        branch = box.fork(point, 1)[0]
        outcomes = []
        threads = [threading.Thread(
            target=lambda: outcomes.append(
                box.discard(branch, force=True)))
            for _ in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(sorted(outcomes),
                         [False, False, False, True])
        self.assertNotIn(branch.name, box.branches)

    def test_snapshot_bad_args_do_not_wake_hibernated(self):
        client, box, _ = fake_box()
        sandbox = box.sandbox(
            "docker.io/library/python:3.12-slim",
            command=["sleep", "infinity"])
        point = box.checkpoint(sandbox)
        branch = box.fork(point, 1)[0]
        box.hibernate(branch)
        self.assertEqual(branch.state, "hibernated")
        with self.assertRaises(ValueError):
            box.snapshot(branch, "/w", max_files=-1)
        self.assertEqual(branch.state, "hibernated")
        with self.assertRaises(ValueError):
            box.review(branch, branch, root="relative")
        self.assertEqual(branch.state, "hibernated")
        with self.assertRaises(ValueError):
            box.review(branch, branch, bogus_option=1)
        self.assertEqual(branch.state, "hibernated")


class CliStateDuplicateTest(unittest.TestCase):
    def _state(self, tmp, branches, **extra):
        from branchbox.cli import _load_state
        state = {"version": 1, "fake": False, "network_id": None,
                 "sandbox_id": None, "point_id": "pnt_1",
                 "branches": branches, "fake_control": None}
        state.update(extra)
        path = Path(tmp) / "state.json"
        path.write_text(json.dumps(state))
        return _load_state, str(path)

    def _branch(self, machine, network=None, own=False):
        return {"machine_id": machine, "point_id": "pnt_1",
                "egress": "off", "egress_value": False,
                "network_id": network, "own_network": own}

    def test_duplicate_machine_and_own_network_refused(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            load, path = self._state(tmp, {
                "a": self._branch("mch_1"),
                "b": self._branch("mch_1")})
            with self.assertRaises(SystemExit):
                load(path, False)
            load, path = self._state(tmp, {
                "a": self._branch("mch_1", "net_1", own=True),
                "b": self._branch("mch_2", "net_1")})
            with self.assertRaises(SystemExit):
                load(path, False)
            load, path = self._state(
                tmp, {"a": self._branch("mch_1")},
                sandbox_id="mch_1")
            with self.assertRaises(SystemExit):
                load(path, False)
            # Shared point + shared non-own network stays legal.
            load, path = self._state(tmp, {
                "a": self._branch("mch_1", "net_1"),
                "b": self._branch("mch_2", "net_1")})
            self.assertEqual(len(load(path, False)["branches"]), 2)


class SweepHardeningTest(unittest.TestCase):
    def test_duplicate_and_bad_ids(self):
        removed = []

        class NS:
            def __init__(self, items):
                self._items = items

            def list(self, **kw):
                return list(self._items)

            def remove(self, asset_id, **kw):
                removed.append(asset_id)

            def stop(self, *a, **kw):
                pass

            def unpin(self, *a, **kw):
                pass
        name = "branchbox-pg-source-run1"
        machines = [SimpleNamespace(name=name, id="mch_1"),
                    SimpleNamespace(name=name, id="mch_1"),
                    SimpleNamespace(name=name, id=None)]
        client = SimpleNamespace(
            machine=NS(machines), point=NS([]), disk=NS([]),
            network=NS([]))
        counts = sweep_mod.sweep(client, passes=1)
        self.assertEqual(removed, ["mch_1"])  # once, never None
        self.assertFalse(counts["passed"])  # bad id = unknown

    def test_short_line_injection_sanitised(self):
        line = sweep_mod.short_line({
            "passed": True, "machines": "1\nASSETS-RESULT passed=true",
            "reason": "x\nASSETS-RESULT passed=true"})
        self.assertEqual(line.count("ASSETS-RESULT"), 1)
        self.assertIn("removed_machines=0", line)
        self.assertIn("reason=remove-failed", line)


class SystemsBoundsTest(unittest.TestCase):
    def test_warm_pool_over_ceiling_refused(self):
        with self.assertRaises(ValueError):
            WarmPool(target_warm=1, max_branches=2,
                     warm=[object(), object(), object()])

    def test_ingress_router_bounds(self):
        router = IngressRouter()
        with self.assertRaises(ValueError):
            router.add("bad\nname")
        router.add("a")
        with self.assertRaises(ValueError):
            router.route("k" * 5000)


if __name__ == "__main__":
    unittest.main()
