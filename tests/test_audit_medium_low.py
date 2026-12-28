"""Medium/low audit round regressions: crafted-input crashes,
string-shredding, truthiness bypasses, repr credential leaks,
partial-mutation ordering, and archive/supply checker gaps.

Every test here pins a finding that previously crashed, silently
misbehaved, or leaked on malformed (not merely unusual) input.
"""
import asyncio
import io
import json
import os
import pathlib
import sys
import tarfile
import tempfile
import threading
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

HUGE = 10 ** 400
SURROGATE = "bad\ud800text"


class ServerCraftedSnapshotTest(unittest.TestCase):
    def test_num_huge_int_and_surrogate_text(self):
        from branchbox.server import _clean_text, _coerce, _num
        self.assertEqual(_num(HUGE), 0)
        self.assertNotIn("\ud800", _clean_text(SURROGATE))
        snap = _coerce({"branches": {"a": {"name": SURROGATE,
                                           "age_s": HUGE,
                                           "verified": "false"}},
                        "events": [{"detail": {"x": HUGE}}]})
        json.dumps(snap)  # must encode
        self.assertEqual(snap["verified_count"], 0)

    def test_max_connections_capped(self):
        from branchbox.server import MAX_CONNECTIONS
        self.assertLessEqual(MAX_CONNECTIONS, 4096)


class SystemsCraftedTest(unittest.TestCase):
    def test_warm_pool_huge_p95(self):
        from branchbox.systems import WarmPool
        pool = WarmPool(target_warm=2)
        with self.assertRaises(ValueError):
            pool.plan(0, HUGE)

    def test_ingress_crafted_inflight(self):
        from branchbox.systems import IngressRouter
        router = IngressRouter()
        router.add("a")
        router.endpoints["a"].inflight = "many"
        router.complete("a")  # no TypeError
        router.endpoints["a"].inflight = -5
        router.drain("a")

    def test_postgres_ipv4_host_and_zone_refused(self):
        from branchbox.systems import PostgresBranchPlan
        plan = PostgresBranchPlan(source="main", branch="b1", point_id="p1")
        self.assertIn("127.0.0.1", plan.connection_string("127.0.0.1"))
        with self.assertRaises(Exception):
            plan.connection_string("999.999.999.999")
        with self.assertRaises(Exception):
            plan.connection_string("fe80::1%eth0")

    def test_ebpf_dict_rule_and_define_forgery(self):
        from branchbox.systems import compile_ebpf_egress, verify_ebpf_source
        with self.assertRaises(Exception):
            compile_ebpf_egress([{"cidr": "10.0.0.0/8"}])
        src = compile_ebpf_egress([("10.0.0.0/8", 443)])
        forged = "#define proto 0\n" + src
        self.assertFalse(
            verify_ebpf_source(forged)["checks"]["defines_exact"])
        self.assertFalse(verify_ebpf_source(src + SURROGATE)["passed"])


class RuntimeTest(unittest.TestCase):
    def test_socket_path_regular_file_not_deleted(self):
        from virtax.runtime import serve_guest_service
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "svc.sock")
            pathlib.Path(path).write_text("operator data")
            with self.assertRaises(Exception):
                serve_guest_service(path, object())
            self.assertEqual(pathlib.Path(path).read_text(),
                             "operator data")


class IdsErrorsTest(unittest.TestCase):
    def test_kind_of_shape_and_bounded_repr(self):
        from virtax.ids import checked, kind_of
        self.assertIsNone(kind_of("mch_" + "x" * 300))
        self.assertIsNone(kind_of("mch_has space"))
        with self.assertRaises(Exception) as ctx:
            checked("x" * 10000, "machine")
        self.assertLess(len(str(ctx.exception)), 500)
        with self.assertRaises(Exception):
            checked("mch_abc", ["unhashable"])

    def test_failure_sanitised(self):
        from virtax.errors import Failure, failure_from
        f = Failure(cls="invalid", code="bad\x00code", message="m" * 100000,
                    fields={str(i): i for i in range(1000)})
        self.assertNotIn("\x00", f.code)
        self.assertLessEqual(len(f.message), 4096)
        self.assertLessEqual(len(f.fields), 256)
        self.assertEqual(
            failure_from("invalid", ["x"], detail_type=5).code,
            "unknown")


def _make_box():
    from branchbox import Branchbox
    from virtax import connect
    from virtax.testing import InMemoryControl
    box = Branchbox(connect(transport=InMemoryControl()))
    sandbox = box.sandbox("docker.io/library/python:3.12-slim",
                          command=["sleep", "infinity"])
    return box, box.checkpoint(sandbox)


class CoreGateTest(unittest.TestCase):
    def test_verified_string_false_does_not_bypass(self):
        box, point = _make_box()
        branch = box.fork(point, 1)[0]
        branch.verified = "false"
        with self.assertRaises(Exception):
            box.discard(branch)

    def test_egresses_string_refused(self):
        box, point = _make_box()
        with self.assertRaises(Exception):
            box.fork(point, 1, egresses="off")

    def test_async_run_all_strict(self):
        from branchbox import AsyncBranchbox
        from virtax import aconnect
        from virtax.testing import AsyncFakeTransport, InMemoryControl

        async def run():
            box = AsyncBranchbox(
                aconnect(transport=AsyncFakeTransport(InMemoryControl())))
            sandbox = await box.sandbox(
                "docker.io/library/python:3.12-slim",
                command=["sleep", "infinity"])
            branch = (await box.fork(
                await box.checkpoint(sandbox), 1))[0]
            with self.assertRaises(Exception):
                await box.run_all([branch], ["true"],
                                  return_exceptions="false")
            with self.assertRaises(Exception):
                await box.run_all([branch, branch], ["true"])
            with self.assertRaises(Exception):
                await box.run_all("ab", ["true"])
        asyncio.run(run())


class CliStateTest(unittest.TestCase):
    def test_branches_parsing(self):
        from branchbox.cli import build_parser
        parser = build_parser()
        self.assertEqual(parser.parse_args(
            ["--branches", "5", "demo"]).branches, 5)
        self.assertEqual(parser.parse_args(
            ["demo", "--branches", "7"]).branches, 7)

    def test_save_state_nan_refused(self):
        from branchbox.cli import _save_state
        box, point = _make_box()
        branch = box.fork(point, 1)[0]
        branch.created_at = float("nan")
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(Exception):
                _save_state(os.path.join(td, "s.json"), box, fake=True)


class ConvertTest(unittest.TestCase):
    def test_timestamp_negative_and_microseconds(self):
        from virtax.convert import timestamp_in
        out = timestamp_in(-0.0001)
        self.assertEqual(out["seconds"], -1)
        self.assertEqual(out["nanos"], 999900000)
        from datetime import datetime, timezone
        out = timestamp_in(datetime(2026, 1, 1, microsecond=123456,
                                    tzinfo=timezone.utc))
        self.assertEqual(out["nanos"], 123456000)

    def test_env_value_bounded_and_surrogate(self):
        from virtax.convert import env_value_in
        with self.assertRaises(Exception):
            env_value_in("x" * 200000)
        with self.assertRaises(Exception):
            env_value_in(SURROGATE)

    def test_services_nan_config_refused(self):
        from virtax.convert import services_in
        with self.assertRaises(Exception):
            services_in([{"service": "s",
                          "config": {"x": float("nan")}}])


class ModelsMalformedWireTest(unittest.TestCase):
    def test_session_token_not_in_repr(self):
        from virtax.models import Person, Session
        session = Session(token="sekrit-token-value",
                          person=Person(id="p1", email="a@b.c"))
        self.assertNotIn("sekrit-token-value", repr(session))

    def test_secret_ref_string_not_shredded(self):
        from virtax.models import SecretRef
        ref = SecretRef.from_wire("ab")
        self.assertEqual((ref.store, ref.name), ("", ""))

    def test_malformed_containers_degrade(self):
        from virtax.models import (Certificate, ClusterEvent, Host,
                                   Machine, Node, PublicPort, Zone)
        machine = Machine.from_wire(
            {"id": "mch_1", "shape": {"devices": "abc"},
             "run": {"command": "ls -la"}, "arriving": "x",
             "called_off": 5})
        self.assertEqual(machine.command, [])
        self.assertEqual(machine.devices, [])
        port = PublicPort.from_wire(
            {"id": "prt_1", "to": "x", "from": "0.0.0.0/0"})
        self.assertIsNone(port.to)
        self.assertIsNone(port.from_)
        host = Host.from_wire({"id": "hst_1", "dns": {"owner": "x"},
                               "to": 5})
        self.assertIsNone(host.to)
        zone = Zone.from_wire({"id": "zon_1", "name_servers": "ns1",
                               "records": ["x"]})
        self.assertEqual(zone.name_servers, [])
        self.assertEqual(zone.records, [])
        cert = Certificate.from_wire(
            {"id": "crt_1", "hostnames": "a.example",
             "secrets": "x"})
        self.assertEqual(cert.hostnames, [])
        node = Node.member_from_wire(
            {"node": {"kind": "evil", "worker": {"name": "w"}},
             "has": "x", "overcommit": "x", "applies": "x"})
        self.assertIn(node.kind, ("worker", "ingress"))
        self.assertIsNone(ClusterEvent.from_wire({"what": 5}))


class ClientGuardTest(unittest.TestCase):
    def test_positive_int(self):
        from virtax.client import _positive_int
        for bad in (True, 0, -1, 1.5, "2"):
            with self.assertRaises(Exception):
                _positive_int(bad, "count")
        self.assertEqual(_positive_int(2, "count"), 2)

    def test_exec_timeout_dict_bounded(self):
        from virtax.client import _exec_spec
        with self.assertRaises(Exception):
            _exec_spec(["true"], timeout={"seconds": 10 ** 9})
        with self.assertRaises(Exception):
            _exec_spec(["true"],
                       timeout={"seconds": 1, "nanos": 10 ** 9})

    def test_signin_pairing_not_in_repr(self):
        from virtax.client import SignIn
        signin = SignIn(code="123456", at="x", _client=object(),
                        _pairing="pairing-secret")
        self.assertNotIn("pairing-secret", repr(signin))


class TransportTest(unittest.TestCase):
    def test_explicit_missing_descriptor_fails(self):
        from virtax.transport import _descriptor_pool
        with self.assertRaises(Exception):
            _descriptor_pool("/nonexistent/descriptor.bin")

    def test_channel_options_bounded(self):
        from virtax.transport import CHANNEL_OPTIONS
        opts = dict(CHANNEL_OPTIONS)
        self.assertEqual(opts["grpc.max_receive_message_length"],
                         16 << 20)


class StreamsTest(unittest.TestCase):
    def test_close_wakes_blocked_iterator(self):
        from virtax.streams import _QueueIterable
        queue_iter = _QueueIterable()
        done = []
        thread = threading.Thread(
            target=lambda: done.extend(list(queue_iter)), daemon=True)
        thread.start()
        queue_iter.close()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())


class ScriptsTest(unittest.TestCase):
    def test_duplicate_pins_refused(self):
        import check_supply_chain
        errors = check_supply_chain.check_requirements_ci(
            "grpcio==1.86.1\ngrpcio==1.0\nprotobuf==6.33.5\nbuild==1.0\n")
        self.assertTrue(any("duplicate" in e for e in errors))

    def test_secret_scan_no_binary_skip(self):
        import check_supply_chain
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "blob.bin").write_bytes(
                b"\x00\x01" + b"AKIA" + b"A" * 16)
            errors = check_supply_chain.check_tracked(
                root, files=["blob.bin"])
            self.assertTrue(errors)

    def test_sbom_duplicate_and_flag(self):
        import generate_sbom
        self.assertEqual(generate_sbom.main(["--out"]), 2)
        self.assertEqual(generate_sbom.main(["--bogus"]), 2)

    def test_wheel_duplicate_and_escaping_members(self):
        import verify_dist
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "x.whl"
            with zipfile.ZipFile(path, "w") as wheel:
                wheel.writestr("../evil.py", "x")
                wheel.writestr("a.py", "x")
                wheel.writestr("a.py", "y")
            errors = verify_dist.check_wheel(path, "0.2.0")
            self.assertTrue(any("duplicate" in e for e in errors))
            self.assertTrue(any("escaping" in e for e in errors))

    def test_sdist_device_member(self):
        import verify_dist
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "x.tar.gz"
            with tarfile.open(path, "w:gz") as tar:
                info = tarfile.TarInfo("branchbox-0.2.0/dev0")
                info.type = tarfile.CHRTYPE
                info.devmajor, info.devminor = 1, 3
                tar.addfile(info)
            errors = verify_dist.check_sdist(path, "0.2.0")
            self.assertTrue(any("device" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
