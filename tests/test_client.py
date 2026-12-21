import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from virtax import GiB, VirtaxError, connect, failed, id as vid
from virtax.testing import InMemoryControl
from virtax.transport import parse_endpoint, resolve_options


class EndpointTest(unittest.TestCase):
    def test_https_is_tls_443(self):
        ep = parse_endpoint("https://api.example.com")
        self.assertEqual((ep.target, ep.tls), ("api.example.com:443", True))

    def test_bare_is_plaintext_7400(self):
        ep = parse_endpoint("10.0.0.5")
        self.assertEqual((ep.target, ep.tls), ("10.0.0.5:7400", False))

    def test_https_with_port_refused(self):
        with self.assertRaises(VirtaxError) as ctx:
            parse_endpoint("https://api.example.com:8443")
        self.assertEqual(ctx.exception.code, "not-an-api")

    def test_no_api_env(self):
        env = {k: v for k, v in os.environ.items()
               if k not in ("VIRTAX_API", "VIRTAX_API_KEY")}
        old = dict(os.environ)
        os.environ.clear(); os.environ.update(env)
        try:
            with self.assertRaises(VirtaxError) as ctx:
                resolve_options()
            self.assertEqual(ctx.exception.code, "no-api")
        finally:
            os.environ.clear(); os.environ.update(old)

    def test_env_fallback_and_override(self):
        os.environ["VIRTAX_API"] = "env-host"
        os.environ["VIRTAX_API_KEY"] = "env-key"
        try:
            self.assertEqual(resolve_options(), ("env-host", "env-key"))
            self.assertEqual(resolve_options("given", api_key="k"),
                             ("given", "k"))
        finally:
            del os.environ["VIRTAX_API"], os.environ["VIRTAX_API_KEY"]


class IdTest(unittest.TestCase):
    def test_checked(self):
        self.assertEqual(vid.machine("mch_abc"), "mch_abc")
        self.assertEqual(vid.kind("pnt_xyz"), "point")
        with self.assertRaises(VirtaxError):
            vid.machine("dsk_abc")


class CoreFlowTest(unittest.TestCase):
    def setUp(self):
        self.fake = InMemoryControl()
        self.client = connect(transport=self.fake)

    def test_fresh_machine_exec_fs(self):
        c = self.client
        network = c.network.create(name="customer 1")
        image = c.image.oci("docker.io/library/python:3.12-slim")
        machine = c.machine.create(
            from_=image, name="demo", cpus=2, memory=GiB(2),
            command=["sleep", "infinity"],
            devices=[c.machine.net(network, egress=False)],
            wait=True, timeout=5)
        self.assertEqual(machine.phase, "running")
        self.assertEqual(machine.cpus, 2)
        result = c.machine.exec(machine, ["echo", "hi"])
        self.assertEqual((result.code, result.text), (0, "echo hi\n"))
        c.machine.fs.write(machine, "/tmp/note.txt", "hello")
        self.assertEqual(c.machine.fs.read_text(machine, "/tmp/note.txt"),
                         "hello")
        self.assertTrue(c.machine.fs.exists(machine, "/tmp/note.txt"))
        self.assertEqual([e.name for e in c.machine.fs.list(machine, "/tmp")],
                         ["note.txt"])
        c.machine.stop(machine, wait=True, timeout=5)
        self.assertEqual(c.machine.get(machine).phase, "stopped")
        removed = c.machine.remove(machine, disks="boot")
        self.assertEqual(len(removed["disks"]), 1)

    def test_capture_fork_rollback(self):
        c = self.client
        image = c.image.oci("docker.io/library/alpine:3.20")
        source = c.machine.create(from_=image, name="src", wait=True, timeout=5)
        c.machine.fs.write(source, "/state.txt", "before")
        point = c.machine.capture(source, name="snap", wait=True)
        self.assertTrue(point.ready)
        self.assertIn("boot", point.disks)
        clone = c.machine.create(from_=c.image.point(point), name="clone",
                                 wait=True, timeout=5)
        self.assertNotEqual(clone.id, source.id)
        # fork carries the source filesystem state in the fake
        self.assertEqual(c.machine.fs.read_text(clone, "/state.txt"), "before")
        with self.assertRaises(VirtaxError) as ctx:
            c.machine.create(from_=c.image.point(point), cpus=4)
        self.assertEqual(ctx.exception.code, "not-from-a-point")

    def test_missing_machine_error_class(self):
        with self.assertRaises(VirtaxError) as ctx:
            self.client.machine.get("mch_nope")
        self.assertTrue(failed(ctx.exception, "missing"))
        self.assertEqual(ctx.exception.code, "no-such-machine")

    def test_disk_lifecycle_and_wait_ready(self):
        c = self.client
        disk = c.disk.create(size=GiB(10), name="data", wait=True)
        self.assertTrue(disk.ready)
        grown = c.disk.grow(disk, size=GiB(20))
        self.assertEqual(grown.size, GiB(20))
        copy = c.wait_for_ready(c.disk.copy(disk))
        self.assertNotEqual(copy.id, disk.id)
        c.disk.remove(copy)
        self.assertEqual(len(c.disk.list()), 1)

    def test_egress_rules_wire_shape(self):
        c = self.client
        network = c.network.create()
        image = c.image.oci("docker.io/library/alpine:3.20")
        machine = c.machine.create(
            from_=image, devices=[c.machine.net(network)], wait=True, timeout=5)
        c.machine.set_egress(machine, "main", [
            {"action": "allow", "to": "1.1.1.1/32", "protocol": "udp",
             "ports": [53]}])
        service, method, req = self.fake.calls[-1]
        self.assertEqual((service, method), ("Machine", "Egress"))
        rule = req["egress"]["rules"]["rules"][0]
        self.assertEqual(rule["action"], "ACTION_ALLOW")
        self.assertEqual(rule["protocol"], "PROTOCOL_UDP")
        self.assertEqual(rule["ports"], [{"port": 53}])

    def test_until_timeout(self):
        c = self.client
        image = c.image.oci("docker.io/library/alpine:3.20")
        machine = c.machine.create(from_=image, wait=True, timeout=5)
        with self.assertRaises(VirtaxError) as ctx:
            c.machine.until(machine, "hibernated", timeout=0.3,
                            poll_interval=0.05)
        self.assertEqual(ctx.exception.code, "timed-out")


if __name__ == "__main__":
    unittest.main()
