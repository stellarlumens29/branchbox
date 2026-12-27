"""Gap-closure tests: license, machine conveniences, fs.read_stream,
failure-details decoding, leader following, Arrival waits. Fake-only:
InMemoryControl + hand-encoded google.rpc.Status bytes, no protobuf."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from virtax import GiB, VirtaxError, aconnect, connect
from virtax.errors import (KNOWN_CODES, decode_status_details, failure_from,
                           failure_of, fields_of)
from virtax.models import LicenseSeen, Machine, judged
from virtax.testing import AsyncFakeTransport, FakeTransport, InMemoryControl
from virtax.transport import (_grpc_error, choose_leader, host_port,
                              is_no_leader, no_leader_delays)


def make_machine(client):
    network = client.network.create(name="n")
    image = client.image.oci("docker.io/library/busybox:latest")
    return client.machine.create(
        from_=image, cpus=2, memory=GiB(1), command=["sleep", "infinity"],
        devices=[client.machine.net(network, egress=False)],
        wait=True, timeout=5)


class LicenseTest(unittest.TestCase):
    def setUp(self):
        self.fake = InMemoryControl()
        self.client = connect(transport=self.fake)

    def test_install_get_remove(self):
        seen = self.client.license.get()
        self.assertEqual((seen.state, seen.cluster), ("none", "fake-cluster"))
        seen = self.client.license.install("virtax-lic1_fakefakefake")
        self.assertEqual(seen.state, "valid")
        self.assertEqual(seen.license.licensee, "Fake Licensee")
        self.assertEqual(seen.license.terms, "commercial")
        self.assertEqual(self.client.license.get().state, "valid")
        self.assertEqual(self.client.license.remove().state, "none")
        with self.assertRaises(VirtaxError) as ctx:
            self.client.license.remove()
        self.assertEqual((ctx.exception.cls, ctx.exception.code),
                         ("missing", "no-license"))

    def test_bad_text_not_echoed(self):
        with self.assertRaises(VirtaxError) as ctx:
            self.client.license.install("secret-license-text")
        self.assertEqual(ctx.exception.code, "not-taken")
        self.assertEqual(ctx.exception.fields.get("why"), "not-a-license")
        self.assertNotIn("secret-license-text", str(ctx.exception))

    def test_seen_states_parse(self):
        rejected = LicenseSeen.from_wire({
            "cluster": "c1",
            "rejected": {"why": "REJECTION_BAD_SIGNATURE"}})
        self.assertEqual((rejected.state, rejected.why),
                         ("rejected", "bad-signature"))
        soon = LicenseSeen.from_wire({"expiring_soon": {"license": {
            "id": "lic_1", "features": ["FEATURE_USAGE_REPORTS_OPT_OUT"],
            "terms": "TERMS_SMALL_COMPANY"}}})
        self.assertEqual(soon.state, "expiring-soon")
        self.assertEqual(soon.license.features, ["usage-reports-opt-out"])
        self.assertEqual(soon.license.terms, "small-company")


class MachineConvenienceTest(unittest.TestCase):
    def setUp(self):
        self.fake = InMemoryControl()
        self.client = connect(transport=self.fake)
        self.machine = make_machine(self.client)

    def test_net_block_state_and_missing(self):
        net = self.client.machine.net(self.machine, "main")
        self.assertEqual(net["kind"], "net")
        block = self.client.machine.block(self.machine, "boot")
        self.assertEqual(block["kind"], "block")
        with self.assertRaises(VirtaxError) as ctx:
            self.client.machine.net(self.machine, "nope")
        self.assertEqual(ctx.exception.code, "no-such-device")
        # constructor dispatch still builds device dicts
        built = self.client.machine.net("net_123", egress=False)
        self.assertEqual(built["kind"], "net")

    def test_cpu_memory_conveniences(self):
        m = self.client.machine.add_cpu(self.machine)
        self.assertEqual(m.cpus, 3)
        m = self.client.machine.remove_cpu(self.machine, 2)
        self.assertEqual(m.cpus, 1)
        m = self.client.machine.add_memory(self.machine, GiB(1))
        self.assertEqual(m.memory, GiB(2))
        m = self.client.machine.remove_memory(self.machine, GiB(1))
        self.assertEqual(m.memory, GiB(1))

    def test_watch_yields_change(self):
        watch = self.client.machine.watch(self.machine, refollow=False)
        first = next(watch)
        self.assertEqual(first.phase, "running")
        self.fake.machines[self.machine.id]["phase"] = "PHASE_PAUSED"
        self.fake._event("machine_phase", {"machine": self.machine.id})
        second = next(watch)
        self.assertEqual(second.phase, "paused")
        with self.assertRaises(StopIteration):
            next(watch)

    def test_watch_ends_on_removed(self):
        wire = {"id": "mch_1", "shape": {"kind": "KIND_OCI", "cpus": 1,
                                         "memory": 1, "devices": []},
                "phase": "PHASE_RUNNING", "wanted": "PHASE_RUNNING",
                "on": "worker-0"}
        fake = FakeTransport({
            ("Machine", "Get"): lambda r: wire,
            ("Cluster", "Events"): lambda r: iter([
                {"at": 1, "what": "machine_removed",
                 "machine_removed": {"machine": "mch_1"}}]),
        })
        states = list(connect(transport=fake).machine.watch(
            "mch_1", refollow=False))
        self.assertEqual(len(states), 1)

    def test_moving_stream_and_not_moving(self):
        with self.assertRaises(VirtaxError) as ctx:
            list(self.client.machine.moving(self.machine))
        self.assertEqual(ctx.exception.code, "not-moving")
        self.fake.machines[self.machine.id]["moving"] = "worker-1"
        steps = [p.step for p in self.client.machine.moving(self.machine)]
        self.assertEqual(steps, ["preparing", "copying-memory",
                                 "switching-over", "done"])

    def test_console_tunnel_echo(self):
        console = self.client.machine.console(self.machine)
        console.write(b"ls\n")
        self.assertEqual(next(console.output), b"ls\n")
        console.end()
        tunnel = self.client.machine.tunnel(self.machine, 8080)
        tunnel.write(b"ping")
        self.assertEqual(next(tunnel.output), b"ping")
        tunnel.end()

    def test_spawn_write_exit(self):
        process = self.client.machine.spawn(self.machine, ["cat"])
        process.write(b"hello\n")
        self.assertEqual(next(process.output), b"hello\n")
        process.resize(100, 40)
        process.end()
        self.assertEqual(process.wait(timeout=5), {"code": 0})

    def test_spawn_signal(self):
        process = self.client.machine.spawn(self.machine, ["sleep", "9"])
        process.signal("term")
        self.assertEqual(process.wait(timeout=5), {"signal": "term"})

    def test_join_kept_and_missing(self):
        self.client.machine.exec(self.machine, ["worker", "--serve"],
                                 keep=True, as_="worker")
        joined = self.client.machine.join(self.machine, "worker")
        self.assertEqual(next(joined.output), b"worker --serve\n")
        joined.end()
        self.assertEqual(joined.wait(timeout=5), {"code": 0})
        missing = self.client.machine.join(self.machine, "ghost")
        with self.assertRaises(VirtaxError) as ctx:
            missing.wait(timeout=5)
        self.assertEqual(ctx.exception.code, "no-such-exec")
        with self.assertRaises(VirtaxError) as ctx:
            self.client.machine.exec(self.machine, ["x"], keep=True,
                                     as_="worker")
        self.assertEqual(ctx.exception.code, "name-taken")

    def test_connect_defaults(self):
        process = self.client.machine.connect(self.machine)
        process.end()
        self.assertEqual(process.wait(timeout=5), {"code": 0})
        start = [c for c in self.fake.calls
                 if c[:2] == ("Inside", "Exec")][-1][2]["requests"][0]
        spec = start["start"]["exec"]
        self.assertEqual(spec["command"], ["/bin/sh"])
        self.assertEqual(spec["terminal"], {"columns": 80, "rows": 24})

    def test_service_channel(self):
        channel = self.client.machine.service(self.machine, "metrics")
        self.assertEqual(channel.unary("get", b"req"), b"req")
        self.assertEqual(
            channel.unary("get", b"req", timeout=5), b"req")
        with self.assertRaises(VirtaxError):
            channel.unary("get", b"req", timeout=0)
        stream = channel.stream("watch")
        stream.send(b"a")
        self.assertEqual(next(stream.answers), b"a")
        stream.end()
        wrapped = channel.as_(lambda ch: ("wrapped", ch.service))
        self.assertEqual(wrapped, ("wrapped", "metrics"))

    def test_env_and_services(self):
        m = self.client.machine.set_environment(self.machine, {
            "env": {"A": "1"}, "env_from": ["sto_1"],
            "files": [{"path": "/run/key",
                       "secret": {"store": "sto_1", "name": "k"}}]})
        self.assertEqual(m.env, {"A": "1"})
        m = self.client.machine.set_env(self.machine, "B",
                                        {"store": "sto_1", "name": "b"})
        self.assertEqual(m.env["B"], {"store": "sto_1", "name": "b"})
        wire_env = self.fake.machines[self.machine.id]["inside"]["environment"]
        self.assertEqual(wire_env["env_from"], ["sto_1"])  # preserved
        self.assertEqual(len(wire_env["files"]), 1)        # preserved
        m = self.client.machine.set_env(self.machine, "A", None)
        self.assertNotIn("A", m.env)

        m = self.client.machine.add_service(self.machine, "metrics",
                                            {"port": 9100})
        self.assertEqual(m.services,
                         [{"service": "metrics", "config": {"port": 9100}}])
        m = self.client.machine.configure_service(self.machine, "metrics",
                                                  {"port": 9200})
        self.assertEqual(m.services[0]["config"], {"port": 9200})
        m = self.client.machine.add_service(self.machine, "agent")
        self.assertEqual(len(m.services), 2)
        m = self.client.machine.remove_service(self.machine, "metrics")
        self.assertEqual([s["service"] for s in m.services], ["agent"])


class FsStreamTest(unittest.TestCase):
    def setUp(self):
        self.fake = InMemoryControl()
        self.client = connect(transport=self.fake)
        self.machine = make_machine(self.client)

    def test_read_stream_chunks(self):
        self.client.machine.fs.write(self.machine, "/tmp/a.txt", "hello")
        chunks = list(self.client.machine.fs.read_stream(
            self.machine, "/tmp/a.txt"))
        self.assertEqual(b"".join(chunks), b"hello")
        self.assertEqual(self.client.machine.fs.read(
            self.machine, "/tmp/a.txt", offset=1, length=3), b"ell")

    def test_cut_short(self):
        fake = FakeTransport({("Fs", "Read"): lambda r: iter([
            {"bytes": b"hi"}, {"end": {"sent": 5}}])})
        client = connect(transport=fake)
        with self.assertRaises(VirtaxError) as ctx:
            client.machine.fs.read("mch_1", "/x")
        self.assertEqual((ctx.exception.cls, ctx.exception.code),
                         ("unavailable", "cut-short"))


def varint(n):
    out = b""
    while True:
        byte = n & 0x7F
        n >>= 7
        out += bytes([byte | (0x80 if n else 0)])
        if not n:
            return out


def field_bytes(number, payload):
    return varint(number << 3 | 2) + varint(len(payload)) + payload


def field_varint(number, value):
    return varint(number << 3) + varint(value)


def status_bin(code, message, details):
    """google.rpc.Status{1:code,2:message,3:[Any{1:type_url,2:value}]}"""
    out = field_varint(1, code) + field_bytes(2, message.encode())
    for type_name, value in details:
        any_msg = field_bytes(1, f"type.googleapis.com/{type_name}".encode())
        any_msg += field_bytes(2, value)
        out += field_bytes(3, any_msg)
    return out


class FailureDecodingTest(unittest.TestCase):
    def test_detail_type_names_code(self):
        detail = field_bytes(1, b"mch_404")
        data = status_bin(5, "no such machine",
                          [("virtax.control.machine.NoSuchMachine", detail)])
        error = failure_of(5, "no such machine", data)
        self.assertEqual((error.cls, error.code, error.failure.proposed),
                         ("missing", "no-such-machine", False))
        # no descriptor pool: generic wire fields keyed by number
        self.assertEqual(error.fields[1], "mch_404")

    def test_renamed_detail(self):
        data = status_bin(9, "held", [("virtax.control.disk.DiskHeld", b"")])
        self.assertEqual(failure_of(9, "held", data).code,
                         "disk-held-by-point")

    def test_by_reason_and_slug(self):
        known = failure_of(5, "no such machine")
        self.assertEqual((known.code, known.failure.proposed),
                         ("no-such-machine", False))
        unknown = failure_of(3, "some brand new refusal")
        self.assertEqual((unknown.code, unknown.failure.proposed),
                         ("some-brand-new-refusal", True))
        self.assertIn("no-such-machine", KNOWN_CODES)
        self.assertGreaterEqual(len(KNOWN_CODES), 139)

    def test_special_branches(self):
        outcome = status_bin(14, "", [("virtax.cluster.OutcomeUnknown", b"")])
        self.assertEqual(failure_of(14, "", outcome).code, "outcome-unknown")
        self.assertEqual(failure_of(4, "").code, "timed-out")
        self.assertEqual(failure_of(1, "").code, "cancelled")
        not_in_api = failure_of(12, "Not yet implemented")
        self.assertEqual((not_in_api.code, not_in_api.failure.proposed),
                         ("not-in-api", True))
        unmapped = failure_of(13, "boom")
        self.assertEqual((unmapped.cls, unmapped.code),
                         ("unavailable", "internal"))

    def test_fields_of_parity(self):
        fields = fields_of({
            "machine_id": "mch_1", "empty": "", "nothing": None,
            "secret": {"store": "sto_1", "name": "k"},
            "path": b"/tmp/x",
            "lacks": [{"cpus": {"wanted": 4, "free": 1}}]})
        self.assertEqual(fields["machineId"], "mch_1")
        self.assertNotIn("empty", fields)
        self.assertEqual((fields["store"], fields["name"]), ("sto_1", "k"))
        self.assertEqual(fields["path"], "/tmp/x")
        self.assertEqual(fields["lacks"],
                         [{"key": "cpus", "wanted": 4, "free": 1}])

    def test_decode_status_details(self):
        data = status_bin(5, "gone", [("virtax.cluster.NoLeader", b"")])
        decoded = decode_status_details(data)
        self.assertEqual(decoded["code"], 5)
        self.assertEqual(decoded["details"][0][0], "virtax.cluster.NoLeader")
        self.assertTrue(is_no_leader(data))
        self.assertFalse(is_no_leader(b"garbage\xff"))
        self.assertIsNone(decode_status_details(None))

    def test_grpc_error_reads_trailing_metadata(self):
        class FakeCode:
            value = (5, "NOT_FOUND")

        class FakeRpcError(Exception):
            def code(self):
                return FakeCode()

            def details(self):
                return "no such machine"

            def trailing_metadata(self):
                return (("grpc-status-details-bin", status_bin(
                    5, "no such machine",
                    [("virtax.control.machine.NoSuchMachine", b"")])),)

        error = _grpc_error(FakeRpcError())
        self.assertEqual((error.cls, error.code),
                         ("missing", "no-such-machine"))


class LeaderTest(unittest.TestCase):
    def test_choose_leader(self):
        answer = {"leader": "ctl-1", "controls": [
            {"name": "ctl-0", "at": "10.0.0.1"},
            {"name": "ctl-1", "at": "10.0.0.2"}]}
        resolve = lambda at: [at]
        self.assertEqual(choose_leader(answer, ["10.0.0.2"], resolve,
                                       lambda a: False), "10.0.0.2")
        # Unknown-but-reachable is never followed: reachability is not
        # identity and the Bearer token would ride the redirect.
        self.assertIsNone(choose_leader(answer, ["10.0.0.1"], resolve,
                                        lambda a: True))
        self.assertIsNone(choose_leader(answer, ["10.0.0.1"], resolve,
                                        lambda a: False))
        self.assertIsNone(choose_leader({"controls": []}, [], resolve,
                                        lambda a: True))

    def test_backoff_and_host_port(self):
        delays = list(no_leader_delays(2.0))
        self.assertEqual(delays[:3], [0.2, 0.4, 0.8])
        self.assertTrue(all(d <= 1.0 for d in delays))
        self.assertEqual(host_port("10.0.0.1", 7400), "10.0.0.1:7400")
        self.assertEqual(host_port("fd00::1", 7400), "[fd00::1]:7400")


def machine_wire(**over):
    wire = {"id": "mch_1", "shape": {"kind": "KIND_OCI", "cpus": 1,
                                     "memory": 1, "devices": []},
            "phase": "PHASE_RUNNING", "wanted": "PHASE_RUNNING",
            "on": "worker-0"}
    wire.update(over)
    return Machine.from_wire(wire)


class ArrivalTest(unittest.TestCase):
    def test_judged_phase(self):
        arrived = judged(machine_wire(), phase="running", asked="start")
        self.assertTrue(arrived.arrived)
        overtaken = judged(machine_wire(wanted="PHASE_STOPPED"),
                           phase="running", asked="start")
        self.assertTrue(overtaken.overtaken)
        called = judged(machine_wire(
            phase="PHASE_STOPPED", wanted="PHASE_RUNNING",
            called_off={"doing": "DOING_START", "why": "no room"}),
            phase="running", asked="start")
        self.assertTrue(called.called_off)
        self.assertEqual(called.why, "no room")
        self.assertIsNone(judged(
            machine_wire(phase="PHASE_STOPPED"), phase="running"))

    def test_judged_move(self):
        arrived = judged(machine_wire(on="worker-1"), moved_to="worker-1",
                         moved_from="worker-0", move_known=True,
                         asked="move", seen_current=True)
        self.assertTrue(arrived.arrived)
        third = judged(machine_wire(on="worker-2"), moved_to="worker-1",
                       moved_from="worker-0", move_known=True,
                       asked="move", seen_current=True)
        self.assertTrue(third.overtaken)
        undone = judged(machine_wire(on="worker-0"), moved_to="worker-1",
                        moved_from="worker-0", move_known=True,
                        asked="move", seen_switched=True,
                        seen_current=True)
        self.assertTrue(undone.called_off)
        self.assertIn("undone", undone.why)

    def test_lifecycle_arrival_and_legacy_wait(self):
        fake = InMemoryControl()
        client = connect(transport=fake)
        machine = make_machine(client)
        arrival = client.machine.stop(machine, arrival=True, timeout=5)
        self.assertTrue(arrival.arrived)
        self.assertEqual(arrival.machine.phase, "stopped")
        started = client.machine.start(machine, wait=True, timeout=5)
        self.assertEqual(started.phase, "running")  # legacy Machine
        moved = client.machine.move(machine, to="worker-1", arrival=True,
                                    timeout=5)
        self.assertTrue(moved.arrived)
        self.assertEqual(moved.machine.on, "worker-1")

    def test_legacy_wait_overtaken_raises(self):
        fake = InMemoryControl()
        client = connect(transport=fake)
        machine = make_machine(client)
        client.machine.stop(machine, wait=True, timeout=5)
        # someone else wants it stopped while we wait for running:
        # start flips wanted in the fake, so simulate via called_off
        fake.machines[machine.id]["called_off"] = {
            "doing": "DOING_START", "why": "no room on any worker"}
        fake.machines[machine.id]["phase"] = "PHASE_STOPPED"
        fake.machines[machine.id]["wanted"] = "PHASE_STOPPED"
        # _phase clears called_off, so drive _wait_arrival directly
        with self.assertRaises(VirtaxError) as ctx:
            client.machine._wait_arrival(machine, phase="running",
                                         asked="start", timeout=5)
        self.assertEqual(ctx.exception.code, "called-off")


class AsyncGapTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fake = InMemoryControl()
        self.client = aconnect(transport=AsyncFakeTransport(self.fake))
        network = await self.client.network.create(name="n")
        image = await self.client.image.oci("docker.io/library/busybox")
        self.machine = await self.client.machine.create(
            from_=image, cpus=2, memory=GiB(1),
            devices=[self.client.machine.net(network, egress=False)],
            wait=True, timeout=5)

    async def test_license_async(self):
        seen = await self.client.license.install("virtax-lic1_x")
        self.assertEqual(seen.state, "valid")
        self.assertEqual((await self.client.license.remove()).state, "none")

    async def test_spawn_console_tunnel_channel_async(self):
        process = await self.client.machine.spawn(self.machine, ["cat"])
        await process.write(b"hi\n")
        self.assertEqual(await process.output.__anext__(), b"hi\n")
        await process.end()
        self.assertEqual(await process.wait(timeout=5), {"code": 0})

        console = await self.client.machine.console(self.machine)
        await console.write(b"ls\n")
        self.assertEqual(await console.output.__anext__(), b"ls\n")
        await console.end()

        tunnel = await self.client.machine.tunnel(self.machine, 8080)
        await tunnel.write(b"ping")
        self.assertEqual(await tunnel.output.__anext__(), b"ping")
        await tunnel.end()

        channel = await self.client.machine.service(self.machine, "metrics")
        self.assertEqual(await channel.unary("get", b"req"), b"req")

    async def test_env_service_fs_arrival_async(self):
        m = await self.client.machine.set_env(self.machine, "A", "1")
        self.assertEqual(m.env, {"A": "1"})
        m = await self.client.machine.add_service(self.machine, "metrics",
                                                  {"port": 9100})
        self.assertEqual(m.services[0]["config"], {"port": 9100})
        await self.client.machine.fs.write(self.machine, "/tmp/a", "hello")
        chunks = [c async for c in self.client.machine.fs.read_stream(
            self.machine, "/tmp/a")]
        self.assertEqual(b"".join(chunks), b"hello")
        self.assertTrue(await self.client.machine.fs.exists(
            self.machine, "/tmp/a"))
        arrival = await self.client.machine.stop(
            self.machine, arrival=True, timeout=5)
        self.assertTrue(arrival.arrived)
        moved = await self.client.machine.move(
            self.machine, to="worker-1", arrival=True, timeout=5)
        self.assertTrue(moved.arrived)

    async def test_watch_moving_async(self):
        self.fake.machines[self.machine.id]["moving"] = "worker-1"
        steps = [p.step async for p in self.client.machine.moving(
            self.machine)]
        self.assertEqual(steps[-1], "done")
        states = [m async for m in self.client.machine.watch(
            self.machine, refollow=False)]
        self.assertEqual(states[0].id, self.machine.id)

    async def test_async_core_gaps(self):
        disk = await self.client.disk.create(size=GiB(1), wait=True)
        disk = await self.client.disk.grow(disk, size=GiB(2))
        self.assertEqual(disk.size, GiB(2))
        disk = await self.client.disk.pin(disk, on=["worker-0"])
        disk = await self.client.disk.unpin(disk)
        point = await self.client.machine.capture(self.machine, wait=True)
        point = await self.client.point.pin(point)
        point = await self.client.point.unpin(point)
        efi = await self.client.image.efi(disk)
        self.assertEqual(efi.kind, "efi")
        net_state = await self.client.machine.net(self.machine, "main")
        self.assertEqual(net_state["kind"], "net")
        m = await self.client.machine.add_cpu(self.machine)
        self.assertEqual(m.cpus, 3)


if __name__ == "__main__":
    unittest.main()
