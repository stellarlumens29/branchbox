"""Audit highs: strict ingress ports/targets, fork register-failure
cleanup + pin rollback, WarmPool/IngressRouter thread-safety, async
network lock per running loop, sweep bounds/dedupe/name shape,
attestation bounds/labels/digest compare."""
import asyncio
import copy
import hashlib
import importlib.util
import json
import pathlib
import sys
import threading
import unittest
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from branchbox import AsyncBranchbox, Branchbox
from branchbox.systems import IngressRouter, WarmPool
from virtax import aconnect, connect
from virtax.convert import host_target_in, port_or_range_in, target_in
from virtax.testing import AsyncFakeTransport, InMemoryControl

spec = importlib.util.spec_from_file_location(
    "cleanup_leaked_assets", ROOT / "examples" / "cleanup_leaked_assets.py")
sweep_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep_mod)


class IngressConvertTest(unittest.TestCase):
    def test_valid_ports_and_targets(self):
        self.assertEqual(port_or_range_in(80), {"port": 80})
        self.assertEqual(port_or_range_in({"from": 80, "to": 80}),
                         {"ports": {"from": 80, "to": 80}})
        self.assertEqual(port_or_range_in((8000, 9000)),
                         {"ports": {"from": 8000, "to": 9000}})
        self.assertEqual(
            target_in({"machine": "mch_1", "net": "main", "port": 443}),
            {"machine": "mch_1", "net": "main", "port": 443})
        self.assertEqual(
            target_in(SimpleNamespace(machine=SimpleNamespace(id="mch_2"),
                                      net="main", port=22)),
            {"machine": "mch_2", "net": "main", "port": 22})
        self.assertEqual(host_target_in({"machine": "mch_1", "port": 22}),
                         {"machine": "mch_1", "port": 22})

    def test_bad_ports_rejected_not_coerced(self):
        for bad in (True, False, 80.0, 80.9, "80", 0, -1, 65536, None,
                    [80], (80,), (80, 90, 100), {"from": 80},
                    {"to": 90}, {"from": 90, "to": 80},
                    {"from": 0, "to": 80}, {"from": 80, "to": 65536},
                    {"from": True, "to": 80}, {"from": "80", "to": 90},
                    {"from": 80, "to": 90, "extra": 1}, (90, 80),
                    (0, 80), (80.0, 90)):
            with self.assertRaises(ValueError, msg=repr(bad)):
                port_or_range_in(bad)

    def test_bad_targets_rejected(self):
        for bad in ({"machine": "mch_1", "net": "main"},
                    {"machine": "mch_1", "port": 80},
                    {"net": "main", "port": 80},
                    {"machine": "mch_1", "net": "main", "port": 80,
                     "extra": 1},
                    {"machine": "mch_1", "net": 7, "port": 80},
                    {"machine": "mch_1", "net": "", "port": 80},
                    {"machine": "mch_1", "net": None, "port": 80},
                    {"machine": "", "net": "main", "port": 80},
                    {"machine": 7, "net": "main", "port": 80},
                    {"machine": "mch_1", "net": "main", "port": "80"},
                    {"machine": "mch_1", "net": "main", "port": True},
                    {"machine": "mch_1", "net": "main", "port": 0},
                    SimpleNamespace(machine="mch_1", port=80),
                    SimpleNamespace(net="main", port=80),
                    None, "mch_1", 80):
            with self.assertRaises(ValueError, msg=repr(bad)):
                target_in(bad)
        for bad in ({"machine": "mch_1"}, {"port": 22},
                    {"machine": "mch_1", "port": 22, "net": "main"},
                    {"machine": "mch_1", "port": 65536},
                    {"machine": "mch_1", "port": 22.0},
                    SimpleNamespace(machine="mch_1")):
            with self.assertRaises(ValueError, msg=repr(bad)):
                host_target_in(bad)


def make_box():
    control = InMemoryControl()
    box = Branchbox(connect(transport=control))
    sandbox = box.sandbox("docker.io/library/alpine:3.20",
                          command=["sleep", "infinity"])
    return box, sandbox, box.checkpoint(sandbox)


class ForkLeakTest(unittest.TestCase):
    def test_register_failure_removes_machine_network_unpins(self):
        box, sandbox, point = make_box()
        machines_before = {m.id for m in box.client.machine.list()}
        networks_before = {n.id for n in box.client.network.list()}
        pins = []
        real_pin, real_unpin = box.client.point.pin, box.client.point.unpin
        box.client.point.pin = lambda p, **kw: pins.append("pin") or real_pin(p, **kw)
        box.client.point.unpin = lambda p, **kw: pins.append("unpin") or real_unpin(p, **kw)

        def boom(*a, **kw):
            raise RuntimeError("register exploded")
        box._register = boom
        with self.assertRaises(RuntimeError):
            box.fork(point, 1, pin_point=True)
        self.assertEqual(pins, ["pin", "unpin"])
        self.assertEqual(box.branches, {})
        self.assertEqual({m.id for m in box.client.machine.list()},
                         machines_before)
        self.assertEqual({n.id for n in box.client.network.list()},
                         networks_before)

    def test_half_registered_branch_popped(self):
        box, sandbox, point = make_box()
        real_register = box._register

        def half(*a, **kw):
            real_register(*a, **kw)      # inserts, then "emit" fails
            raise RuntimeError("emit exploded")
        box._register = half
        with self.assertRaises(RuntimeError):
            box.fork(point, 1)
        self.assertEqual(box.branches, {})
        self.assertEqual(
            [m.name for m in box.client.machine.list()
             if m.name.startswith("branch-")], [])

    def test_verify_failure_unpins_only_own_pin(self):
        box, sandbox, point = make_box()
        pins = []
        real_pin, real_unpin = box.client.point.pin, box.client.point.unpin
        box.client.point.pin = lambda p, **kw: pins.append("pin") or real_pin(p, **kw)
        box.client.point.unpin = lambda p, **kw: pins.append("unpin") or real_unpin(p, **kw)
        box._verify_branch = lambda b: (_ for _ in ()).throw(
            RuntimeError("verify exploded"))
        with self.assertRaises(RuntimeError):
            box.fork(point, 1)           # no pin_point: no unpin
        self.assertEqual(pins, [])
        with self.assertRaises(RuntimeError):
            box.fork(point, 1, pin_point=True)
        self.assertEqual(pins, ["pin", "unpin"])
        self.assertEqual(box.branches, {})

    def test_successful_fork_keeps_pin(self):
        box, sandbox, point = make_box()
        pins = []
        real_pin, real_unpin = box.client.point.pin, box.client.point.unpin
        box.client.point.pin = lambda p, **kw: pins.append("pin") or real_pin(p, **kw)
        box.client.point.unpin = lambda p, **kw: pins.append("unpin") or real_unpin(p, **kw)
        branches = box.fork(point, 1, pin_point=True)
        self.assertEqual(len(branches), 1)
        self.assertEqual(pins, ["pin"])


class AsyncForkLeakTest(unittest.IsolatedAsyncioTestCase):
    async def test_register_failure_cleanup_and_unpin(self):
        client = aconnect(transport=AsyncFakeTransport(InMemoryControl()))
        box = AsyncBranchbox(client)
        sandbox = await box.sandbox("docker.io/library/alpine:3.20")
        point = await box.checkpoint(sandbox)
        machines_before = {m.id for m in await client.machine.list()}
        networks_before = {n.id for n in await client.network.list()}
        pins = []
        real_pin, real_unpin = client.point.pin, client.point.unpin

        async def pin(p, **kw):
            pins.append("pin")
            return await real_pin(p, **kw)

        async def unpin(p, **kw):
            pins.append("unpin")
            return await real_unpin(p, **kw)
        client.point.pin, client.point.unpin = pin, unpin
        box._register = lambda *a, **kw: (_ for _ in ()).throw(
            RuntimeError("register exploded"))
        with self.assertRaises(RuntimeError):
            await box.fork(point, 2, pin_point=True)
        self.assertEqual(pins, ["pin", "unpin"])
        self.assertEqual(box.branches, {})
        self.assertEqual({m.id for m in await client.machine.list()},
                         machines_before)
        self.assertEqual({n.id for n in await client.network.list()},
                         networks_before)
        await client.close()

    async def test_ensure_network_rebinds_per_loop(self):
        client = aconnect(transport=AsyncFakeTransport(InMemoryControl()))
        box = AsyncBranchbox(client)
        self.assertIsNone(box._network_lock)   # lazy, not init-bound
        net = await box.ensure_network()
        self.assertIs(box._network_lock_loop, asyncio.get_running_loop())
        self.assertIs(await box.ensure_network(), net)
        await client.close()


class AsyncLockAcrossLoopsTest(unittest.TestCase):
    def test_box_reused_across_asyncio_run_calls(self):
        client = aconnect(transport=AsyncFakeTransport(InMemoryControl()))
        box = AsyncBranchbox(client)

        async def use():
            return await box.ensure_network()
        first = asyncio.run(use())
        # A lock bound to the first (now closed) loop must not be
        # reused: second run gets a fresh lock, same network.
        second = asyncio.run(use())
        self.assertIs(first, second)
        asyncio.run(client.close())


class ThreadSafetyTest(unittest.TestCase):
    def test_router_inflight_no_lost_updates(self):
        router = IngressRouter()
        router.add("a")
        threads, per_thread = 8, 500

        def work(n):
            for i in range(per_thread):
                router.route(f"k{n}-{i}")
        workers = [threading.Thread(target=work, args=(n,))
                   for n in range(threads)]
        for w in workers:
            w.start()
        for w in workers:
            w.join()
        self.assertEqual(router.endpoints["a"].inflight,
                         threads * per_thread)

        def complete():
            for _ in range(per_thread):
                router.complete("a")
        workers = [threading.Thread(target=complete)
                   for _ in range(threads)]
        for w in workers:
            w.start()
        for w in workers:
            w.join()
        self.assertEqual(router.endpoints["a"].inflight, 0)
        self.assertEqual(router.drain("a"), "drained")

    def test_router_concurrent_drain_route_complete(self):
        router = IngressRouter()
        router.add("a")
        router.add("b")
        errors = []

        def work(n):
            try:
                for i in range(300):
                    name = router.route(f"k{n}-{i}")
                    if name:
                        router.complete(name)
                    if i == 150:
                        router.drain("a")
            except Exception as error:  # noqa: BLE001
                errors.append(error)
        workers = [threading.Thread(target=work, args=(n,))
                   for n in range(6)]
        for w in workers:
            w.start()
        for w in workers:
            w.join()
        self.assertEqual(errors, [])
        self.assertEqual(sum(e.inflight for e in router.endpoints.values()), 0)

    def test_warm_pool_acquire_hands_each_branch_once(self):
        branches = [object() for _ in range(50)]
        pool = WarmPool(target_warm=50, max_branches=50, warm=list(branches))
        got, lock = [], threading.Lock()

        def work():
            while True:
                branch = pool.acquire()
                if branch is None:
                    return
                with lock:
                    got.append(branch)
        workers = [threading.Thread(target=work) for _ in range(8)]
        for w in workers:
            w.start()
        for w in workers:
            w.join()
        self.assertEqual(len(got), 50)
        self.assertEqual(len({id(b) for b in got}), 50)
        self.assertEqual(len(pool.active), 50)
        # Concurrent release: each returns exactly once.
        def release(chunk):
            for branch in chunk:
                pool.release(branch)
        chunks = [got[i::8] for i in range(8)]
        workers = [threading.Thread(target=release, args=(c,))
                   for c in chunks]
        for w in workers:
            w.start()
        for w in workers:
            w.join()
        self.assertEqual(pool.active, [])
        self.assertEqual(len(pool.warm), 50)


class SweepTest(unittest.TestCase):
    def _client(self, machines=(), points=(), disks=(), networks=()):
        class NS:
            def __init__(self, items):
                self.items = list(items)
                self.removed = []

            def list(self, **kw):
                return list(self.items)

            def remove(self, asset_id, **kw):
                self.removed.append(asset_id)
                self.items = [a for a in self.items if a.id != asset_id]

            def stop(self, asset_id, **kw):
                pass

            def unpin(self, asset_id):
                pass
        client = SimpleNamespace(
            machine=NS(machines), point=NS(points),
            disk=NS(disks), network=NS(networks))
        return client

    @staticmethod
    def asset(asset_id, name):
        return SimpleNamespace(id=asset_id, name=name)

    def test_passes_bounded_and_validated(self):
        client = self._client()
        for bad in (0, -1, 6, 10 ** 9, True, 2.0, "3", None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                sweep_mod.sweep(client, passes=bad)
        self.assertTrue(sweep_mod.sweep(client, passes=5)["passed"])

    def test_operator_prefix_names_never_swept(self):
        keep = [
            self.asset("k1", "branchbox-pg-backup"),
            self.asset("k2", "branchbox-pg-disk"),
            self.asset("k3", "branchbox-pg-prod-2024"),
            self.asset("k4", "branchbox-guest-host-proof"),
            self.asset("k5", "branchbox-guest-host-proof-net"),
            self.asset("k6", "branchbox-pg-source"),
            self.asset("k7", "branchbox-pg-"),
            self.asset("k8", "operator-keep"),
        ]
        client = self._client(machines=keep)
        counts = sweep_mod.sweep(client)
        self.assertTrue(counts["passed"], counts)
        self.assertEqual(counts["machines"], 0)
        self.assertEqual(client.machine.removed, [])
        self.assertEqual(len(client.machine.items), len(keep))

    def test_proof_shapes_still_swept(self):
        client = self._client(
            machines=[
                self.asset("m1", "branchbox-guest-host-proof-123-45678-1"),
                self.asset("m2", "branchbox-pg-source-123-45678-1"),
                self.asset("m3", "branchbox-pg-branch-123-45678-0")],
            points=[self.asset("p1", "branchbox-pg-point-123-45678")],
            networks=[
                self.asset("n1", "branchbox-guest-host-proof-net-123-45678"),
                self.asset("n2",
                           "branchbox-branchbox-pg-branch-123-45678-0-a1b2c3"),
                self.asset("n3",
                           "branchbox-branchbox-pg-source-123-45678-1-a1b2c3")])
        counts = sweep_mod.sweep(client)
        self.assertTrue(counts["passed"], counts)
        self.assertEqual(
            (counts["machines"], counts["points"], counts["networks"]),
            (3, 1, 3))

    def test_removed_ids_deduped_across_passes(self):
        # Stale list: the same machine is listed again on pass 2
        # (and its second remove reports missing). Count once.
        machine = self.asset("m1", "branchbox-pg-source-123-45678-1")
        client = self._client(machines=[machine])
        real_list = client.machine.list
        calls = {"list": 0, "remove": 0}

        def stale_list(**kw):
            calls["list"] += 1
            return [machine] if calls["list"] <= 2 else real_list(**kw)

        def flaky_remove(asset_id, **kw):
            calls["remove"] += 1
            if calls["remove"] == 1:
                raise RuntimeError("in use busy")
            if calls["remove"] == 2:
                client.machine.items = []
                return
            raise RuntimeError("not found")
        client.machine.list = stale_list
        client.machine.remove = flaky_remove
        counts = sweep_mod.sweep(client, passes=3)
        self.assertTrue(counts["passed"], counts)
        self.assertEqual(counts["machines"], 1)


class AttestationHardeningTest(unittest.TestCase):
    def _bundle(self):
        box, sandbox, point = make_box()
        branch = box.fork(point, 1)[0]
        box.run_transactional(branch, ["true"], label="a")
        return box, branch, box.attestation(branch)

    @staticmethod
    def _rechain(bundle):
        """Recompute chain+digest so only the label/bound checks
        can reject the forged bundle."""
        chain = "0" * 64
        for step in bundle["timeline"]:
            raw = {k: v for k, v in step.items() if k != "chain"}
            payload = json.dumps({"prev": chain, "step": raw},
                                 sort_keys=True, separators=(",", ":"),
                                 allow_nan=False)
            chain = hashlib.sha256(payload.encode()).hexdigest()
            step["chain"] = chain
        identity = {k: bundle[k] for k in Branchbox._ATTEST_IDENTITY}
        bundle["timeline_digest"] = Branchbox._attestation_digest(
            identity, chain)
        return bundle

    def test_valid_bundle_still_verifies(self):
        _, _, bundle = self._bundle()
        self.assertTrue(Branchbox.verify_attestation(bundle))

    def test_forged_labels_rejected_even_rechained(self):
        _, _, bundle = self._bundle()
        for field_name, forged in (
                ("egress", "everything"), ("egress", "off "),
                ("egress", ""), ("state", "deleted"),
                ("state", "drained"), ("marker_sha256", "xyz"),
                ("marker_sha256", "A" * 64),
                ("marker_sha256", "a" * 63)):
            tampered = self._rechain(
                {**copy.deepcopy(bundle), field_name: forged})
            self.assertFalse(Branchbox.verify_attestation(tampered),
                             (field_name, forged))
        # Documented labels pass the label gate (digest binds them).
        for field_name, value in (("egress", "custom"),
                                  ("egress", "allowlist"),
                                  ("state", "hibernated"),
                                  ("marker_sha256", "a" * 64),
                                  ("marker_sha256", None)):
            tampered = self._rechain(
                {**copy.deepcopy(bundle), field_name: value})
            self.assertTrue(Branchbox.verify_attestation(tampered),
                            (field_name, value))

    def test_timeline_and_step_size_capped(self):
        _, _, bundle = self._bundle()
        big = copy.deepcopy(bundle)
        big["timeline"] = [dict(bundle["timeline"][0])
                           for _ in range(10001)]
        self.assertFalse(Branchbox.verify_attestation(big))
        huge_step = copy.deepcopy(bundle)
        huge_step["timeline"] = [{"label": "x" * 70000, "chain": "0" * 64}]
        self.assertFalse(Branchbox.verify_attestation(
            self._rechain(huge_step)))
        bad_digest = {**copy.deepcopy(bundle), "timeline_digest": 12345}
        self.assertFalse(Branchbox.verify_attestation(bad_digest))
        bad_chain = copy.deepcopy(bundle)
        bad_chain["timeline"][0]["chain"] = None
        self.assertFalse(Branchbox.verify_attestation(bad_chain))


if __name__ == "__main__":
    unittest.main()
