"""Round-5 deep audit regressions.

Strict-bool gates (the string "false" must never bypass a guard),
bare-string shredding, split/embedded catch-all egress, exec/fs
stream truncation, ingress point(from_=) silent-ignore, eBPF
verifier forgeries, pg_isready negation, dashboard snapshot
whitelist, transport proof ambiguity, stream end/close semantics.
"""
import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from branchbox import Branchbox, compile_ebpf_egress, verify_ebpf_source  # noqa: E402
from branchbox.systems import (IngressRouter, PostgresBranchPlan,  # noqa: E402
                               WarmPool, ebpf_loader_plan, evaluate_legs)
from virtax import VirtaxError, aconnect, connect  # noqa: E402
from virtax.convert import create_machine_request, egress_in  # noqa: E402
from virtax.ids import checked, ref  # noqa: E402
from virtax.testing import AsyncFakeTransport, InMemoryControl  # noqa: E402
from virtax.transport import parse_endpoint, resolve_options  # noqa: E402


def fake_client():
    control = InMemoryControl()
    return connect(transport=control), control


def make_machine(client):
    network = client.network.create(name="n")
    image = client.image.oci("docker.io/library/busybox")
    return client.machine.create(
        from_=image, devices=[client.machine.net(network, egress=False)],
        wait=True)


class StrictBoolGateTest(unittest.TestCase):
    def test_fs_remove_recursive_string_false_refused(self):
        client, _ = fake_client()
        machine = make_machine(client)
        with self.assertRaises((ValueError, VirtaxError)):
            client.machine.fs.remove(machine, "/tmp/x", recursive="false")

    def test_discard_force_string_false_refused(self):
        client, _ = fake_client()
        box = Branchbox(client)
        sandbox = box.sandbox("docker.io/library/busybox",
                              command=["sleep", "infinity"])
        point = box.checkpoint(sandbox)
        branch = box.fork(point, 1)[0]
        branch.verified = False
        with self.assertRaises(ValueError):
            box.discard(branch, force="false")
        self.assertIn(branch.name, box.branches)

    def test_reap_now_inf_refused(self):
        client, _ = fake_client()
        box = Branchbox(client)
        with self.assertRaises(ValueError):
            box.reap_expired(now=float("inf"))

    def test_self_review_refused(self):
        client, _ = fake_client()
        box = Branchbox(client)
        sandbox = box.sandbox("docker.io/library/busybox",
                              command=["sleep", "infinity"])
        point = box.checkpoint(sandbox)
        branch = box.fork(point, 1)[0]
        with self.assertRaises(ValueError):
            box.review(branch, branch)

    def test_run_all_bounds(self):
        client, _ = fake_client()
        box = Branchbox(client)
        with self.assertRaises(ValueError):
            box.run_all([], [], parallel="false")
        with self.assertRaises(ValueError):
            box.run_all([], [], parallel=True, max_workers=0)
        with self.assertRaises(ValueError):
            box.run_all([None] * 300, [["true"]] * 300)


class ShreddingAndEgressTest(unittest.TestCase):
    def test_tags_string_not_shredded(self):
        with self.assertRaises(ValueError):
            create_machine_request(from_="img", tags="prod")

    def test_command_string_not_shredded(self):
        client, _ = fake_client()
        machine = make_machine(client)
        with self.assertRaises((ValueError, VirtaxError)):
            client.machine.exec(machine, "ls -la")

    def test_split_catchall_refused(self):
        with self.assertRaises(ValueError):
            egress_in([{"action": "allow", "to": "0.0.0.0/1"},
                       {"action": "allow", "to": "128.0.0.0/1"}])

    def test_embedded_v4_broad_allow_refused(self):
        for cidr in ("::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48"):
            with self.assertRaises(ValueError, msg=cidr):
                egress_in([{"action": "allow", "to": cidr}])

    def test_ids_strict(self):
        with self.assertRaises(VirtaxError):
            checked("nope", "x")
        with self.assertRaises(VirtaxError):
            ref(SimpleNamespace(id="has space"))


class IngressPointTest(unittest.TestCase):
    def test_port_point_from_applies_restriction(self):
        client, _ = fake_client()
        port = client.port.allocate(range="ports", protocol="tcp")
        pointed = client.port.point(port, from_=["203.0.113.0/24"])
        self.assertEqual(pointed.from_, ["203.0.113.0/24"])

    def test_host_proxy_protocol_string_false_refused(self):
        client, _ = fake_client()
        host = client.host.create(hostname="example.com")
        with self.assertRaises((ValueError, VirtaxError)):
            client.host.proxy_protocol(host, "false")


class SystemsTest(unittest.TestCase):
    def test_pg_isready_negation_refused(self):
        plan = PostgresBranchPlan("prod", "feature_x", "pnt_1")
        verdict = plan.evidence(
            pg_isready_out="host:5432 - not accepting connections",
            wal_replayed=True, lsn="0/16B3748", select_one=True)
        self.assertFalse(verdict["passed"])

    def test_ebpf_verifier_forgeries_refused(self):
        src = compile_ebpf_egress([("93.184.216.0/24", 443)])
        self.assertTrue(verify_ebpf_source(src)["passed"])
        forged = src.replace(
            "    return TC_ACT_SHOT; /* default deny */",
            "    return 0;\n    return TC_ACT_SHOT; /* default deny */")
        self.assertFalse(verify_ebpf_source(forged)["passed"])
        redefined = src + "\n#define TC_ACT_SHOT 0\n"
        self.assertFalse(verify_ebpf_source(redefined)["passed"])

    def test_ebpf_split_catchall_per_service(self):
        with self.assertRaises(ValueError):
            compile_ebpf_egress([("0.0.0.0/1", 443),
                                 ("128.0.0.0/1", 443)])
        # Deliberate over-refusal: disjoint halves on different
        # ports are refused too (fail-closed, round-4 locked).
        with self.assertRaises(ValueError):
            compile_ebpf_egress([("0.0.0.0/1", 443),
                                 ("128.0.0.0/1", 80)])

    def test_warmpool_no_duplicate_handout(self):
        branch = object()
        pool = WarmPool(target_warm=2, max_branches=4)
        pool.warm.append(branch)   # external mutation after init
        pool.active.append(branch)
        self.assertIsNone(pool.acquire())

    def test_ingress_mutated_weight_no_crash(self):
        router = IngressRouter()
        router.add("a")
        router.endpoints["a"].weight = 0
        self.assertIsNone(router.route("k"))
        with self.assertRaises(ValueError):
            router.complete(["unhashable"])

    def test_loader_plan_option_injection_refused(self):
        with self.assertRaises(ValueError):
            ebpf_loader_plan("-foo")
        with self.assertRaises(ValueError):
            ebpf_loader_plan("..")

    def test_evaluate_legs_dedupes_and_caps(self):
        verdict = evaluate_legs({}, ["a", "a", "b"])
        self.assertEqual(verdict["failed_legs"], ["a", "b"])
        verdict = evaluate_legs({}, ["x"] * 100)
        self.assertEqual(verdict["failed_legs"], ["malformed_legs"])


class TransportTest(unittest.TestCase):
    def test_proof_ambiguity_refused(self):
        with self.assertRaises(VirtaxError):
            resolve_options("host", api_key="k", session="s")
        with self.assertRaises(VirtaxError):
            resolve_options("host", api_key="has space")

    def test_endpoint_zone_and_double_dot_refused(self):
        with self.assertRaises(VirtaxError):
            parse_endpoint("[fe80::1%eth0]:443")
        with self.assertRaises(VirtaxError):
            parse_endpoint("https://example.com..")


class DashboardCoerceTest(unittest.TestCase):
    def test_snapshot_whitelist(self):
        from branchbox.server import _coerce
        snap = _coerce({"branches": {"b": {
            "execs": 1, "evil": {"nested": "x" * 100000},
            "attestation": {"chain_verified": "yes"}}},
            "junk": object()})
        branch = snap["branches"]["b"]
        self.assertNotIn("evil", branch)
        self.assertFalse(branch["attestation"]["chain_verified"])
        self.assertNotIn("junk", snap)


class AsyncParityTest(unittest.IsolatedAsyncioTestCase):
    async def test_async_fs_remove_recursive_string_refused(self):
        control = InMemoryControl()
        client = aconnect(transport=AsyncFakeTransport(control))
        network = await client.network.create(name="n")
        image = await client.image.oci("docker.io/library/busybox")
        machine = await client.machine.create(
            from_=image,
            devices=[client.machine.net(network, egress=False)],
            wait=True)
        with self.assertRaises((ValueError, VirtaxError)):
            await client.machine.fs.remove(machine, "/tmp/x",
                                           recursive="false")

    async def test_async_guest_unary_timeout_param(self):
        control = InMemoryControl()
        client = aconnect(transport=AsyncFakeTransport(control))
        network = await client.network.create(name="n")
        image = await client.image.oci("docker.io/library/busybox")
        machine = await client.machine.create(
            from_=image,
            devices=[client.machine.net(network, egress=False)],
            wait=True)
        channel = await client.machine.service(machine, "metrics")
        self.assertEqual(
            await channel.unary("get", b"req", timeout=5), b"req")


if __name__ == "__main__":
    unittest.main()
