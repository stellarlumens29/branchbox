import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from virtax import VirtaxError, aconnect, connect
from virtax.testing import AsyncFakeTransport, FakeTransport, InMemoryControl


class NamespaceTest(unittest.TestCase):
    def setUp(self):
        self.fake = InMemoryControl()
        self.c = connect(transport=self.fake)
        image = self.c.image.oci("docker.io/library/alpine:3.20")
        self.machine = self.c.machine.create(from_=image, wait=True, timeout=5)

    def last(self, service, method):
        calls = [req for s, m, req in self.fake.calls
                 if (s, m) == (service, method)]
        self.assertTrue(calls, f"no {service}.{method} call")
        return calls[-1]

    def test_range(self):
        ranges = self.c.range.list()
        self.assertEqual([r.name for r in ranges], ["ports", "hosts"])
        ports = self.c.range.get("ports")
        self.assertEqual(ports.use, "ports")
        self.assertEqual(ports.only, [{"from": 30000, "to": 32767}])
        with self.assertRaises(VirtaxError):
            self.c.range.get("nope")

    def test_port_lifecycle_and_wire(self):
        port = self.c.port.allocate(
            range="ports", protocol="udp", port=(31000, 31010),
            to={"machine": self.machine, "net": "main", "port": 53},
            from_=["10.0.0.0/8"], name="dns")
        req = self.last("Port", "Allocate")
        self.assertEqual(req["protocol"], "PROTOCOL_UDP")
        self.assertEqual(req["port"], {"ports": {"from": 31000, "to": 31010}})
        self.assertEqual(req["from"], {"blocks": ["10.0.0.0/8"]})
        self.assertEqual(req["to"]["machine"], self.machine.id)
        self.assertEqual((port.port, port.protocol, port.name), (31000, "udp", "dns"))
        self.assertEqual(self.c.port.get(port).id, port.id)
        self.assertEqual(len(self.c.port.list(range="ports",
                                              machine=self.machine)), 1)
        self.assertEqual(self.c.port.update(port, name="dns2").name, "dns2")
        self.assertIsNone(self.c.port.point(port, None).to)
        with self.assertRaises(ValueError):
            self.c.port.allow(port, None)  # no from_ = everyone: refused
        self.assertEqual(
            self.c.port.allow(port, ["0.0.0.0/0", "::/0"]).from_,
            ["0.0.0.0/0", "::/0"])  # everyone only when stated
        self.c.port.release(port)
        self.assertEqual(self.c.port.list(), [])
        with self.assertRaises(VirtaxError) as ctx:
            self.c.port.get("dsk_nope")
        self.assertEqual(ctx.exception.code, "not-an-id")

    def test_gateway_lifecycle(self):
        gw = self.c.gateway.create(
            range="ports", to=self.machine,
            from_=["0.0.0.0/0", "::/0"],  # everyone, stated out loud
            keys=[{"key": "ssh-ed25519 AAAA", "users": ["root"], "name": "laptop"}])
        self.assertEqual(gw.to, self.machine.id)
        self.assertEqual(gw.keys[0].users, ["root"])
        self.assertTrue(gw.host_key["fingerprint"])
        key = self.c.gateway.authorize(gw, "ssh-ed25519 BBBB", users=["deploy"])
        self.assertEqual(len(self.c.gateway.get(gw).keys), 2)
        self.c.gateway.revoke(gw, key)
        self.assertEqual(len(self.c.gateway.list(machine=self.machine)[0].keys), 1)
        self.assertEqual(self.c.gateway.update(gw, name="ssh").name, "ssh")
        self.assertIsNone(self.c.gateway.point(gw, None).to)
        self.assertEqual(self.c.gateway.allow(gw, ["1.2.3.0/24"]).from_,
                         ["1.2.3.0/24"])
        self.c.gateway.remove(gw)
        self.assertEqual(self.c.gateway.list(), [])

    def test_host_lifecycle_and_wire(self):
        host = self.c.host.create(
            hostname="app.example.com", mode="tls",
            from_=["0.0.0.0/0", "::/0"],  # public host, stated
            to={"machine": self.machine, "port": 443},
            certificate={"issuer": "lets-encrypt"}, wakes=True,
            proxy_protocol=True)
        req = self.last("Host", "Create")
        self.assertEqual(req["mode"], "MODE_TLS")
        self.assertEqual(req["certificate"], {"issuer": "lets-encrypt"})
        self.assertTrue(host.ready and host.wakes and host.proxy_protocol)
        self.assertEqual(host.dns["by"], "owner")
        self.assertEqual(len(self.c.host.list(machine=self.machine)), 1)
        self.assertEqual(self.c.host.update(host, name="app").name, "app")
        self.assertIsNone(self.c.host.point(host, None).to)
        cert = self.c.certificate.issue(hostnames=["app.example.com"],
                                        issuer="cluster-ca")
        self.assertEqual(self.c.host.certify(host, cert).certificate, cert.id)
        self.assertEqual(self.c.host.allow(host, ["10.0.0.0/8"]).from_,
                         ["10.0.0.0/8"])
        self.assertFalse(self.c.host.proxy_protocol(host, False).proxy_protocol)
        self.assertTrue(self.c.host.ready(host).ready)
        self.c.host.remove(host)
        self.assertEqual(self.c.host.list(), [])

    def test_zone_records(self):
        zone = self.c.zone.create(domain="example.com", name="main")
        zone = self.c.zone.set(zone, name="app", kind="a",
                               values=["203.0.113.10"])
        req = self.last("Zone", "Set")
        self.assertEqual((req["kind"], req["ttl"]), ("RECORD_KIND_A", 300))
        self.assertEqual(zone.records[0].values, ["203.0.113.10"])
        zone = self.c.zone.set(zone, {"name": "app", "kind": "txt",
                                      "values": ["v=spf1"], "ttl": 60})
        self.assertEqual(len(zone.records), 2)
        zone = self.c.zone.unset(zone, "app", "a")
        self.assertEqual([r.kind for r in zone.records], ["txt"])
        self.assertEqual(self.c.zone.get(zone).domain, "example.com")
        self.assertEqual(len(self.c.zone.list()), 1)
        self.assertEqual(self.c.zone.update(zone, name="z").name, "z")
        self.c.zone.remove(zone)
        self.assertEqual(self.c.zone.list(), [])

    def test_secret_store_never_returns_value(self):
        store = self.c.secret.create_store(secrets={"pw": "hunter2"}, name="app")
        self.assertEqual(store.secrets, ["pw"])
        store = self.c.secret.set(store, "token", b"abc")
        self.assertEqual(store.secrets, ["pw", "token"])
        store = self.c.secret.set_all(store, {"a": "1", "b": "2"})
        self.assertEqual(store.secrets, ["a", "b", "pw", "token"])
        seen = self.c.secret.get(self.c.secret.ref(store, "pw"))
        self.assertEqual(seen.name, "pw")
        self.assertIsNotNone(seen.set)
        self.assertFalse(hasattr(seen, "value"))
        self.assertEqual(len(self.c.secret.list(store)), 4)
        self.assertEqual(self.c.secret.get_store(store).name, "app")
        self.assertEqual(len(self.c.secret.list_stores()), 1)
        self.assertEqual(self.c.secret.update_store(store, name="app2").name,
                         "app2")
        self.c.secret.remove(self.c.secret.ref(store, "a"))
        self.assertNotIn("a", self.c.secret.get_store(store).secrets)
        self.c.secret.remove_store(store)
        self.assertEqual(self.c.secret.list_stores(), [])

    def test_registry_credential_password_forms(self):
        store = self.c.secret.create_store(secrets={"pw": "hunter2"})
        cred = self.c.registry_credential.create(
            registry="ghcr.io", username="stellar",
            password=self.c.secret.ref(store, "pw"))
        req = self.last("RegistryCredential", "Create")
        self.assertEqual(req["secret"], {"store": store.id, "name": "pw"})
        self.assertEqual(cred.secret.name, "pw")
        # secret reports the credential as a user, never its value
        seen = self.c.secret.get(self.c.secret.ref(store, "pw"))
        self.assertEqual(seen.used_by, [cred.id])
        cred = self.c.registry.update(cred, password="plain-text")
        self.assertIsNone(cred.secret)
        self.assertEqual(len(self.c.registry.list(registry="ghcr.io")), 1)
        self.assertEqual(self.c.registry.get(cred).username, "stellar")
        self.c.registry.remove(cred)
        self.assertEqual(self.c.registry.list(), [])

    def test_issuer_and_certificate(self):
        listed = self.c.issuer.list()
        self.assertEqual(listed["default"], "cluster-ca")
        acme = self.c.issuer.get("lets-encrypt")
        self.assertEqual(acme.challenges, ["http-01", "dns-01"])
        self.assertTrue(self.c.issuer.get("cluster-ca").default)
        cert = self.c.certificate.issue(hostnames=["a.example.com"],
                                        issuer="lets-encrypt", name="a")
        self.assertEqual(cert.source, {"kind": "issuer", "issuer": "lets-encrypt"})
        self.assertEqual(self.c.certificate.ready(cert).state, "issued")
        self.assertEqual(self.c.certificate.renew(cert).id, cert.id)
        store = self.c.secret.create_store(secrets={"crt": "PEM", "key": "KEY"})
        given = self.c.certificate.given(
            certificate=self.c.secret.ref(store, "crt"),
            key=self.c.secret.ref(store, "key"))
        self.assertEqual(given.source["kind"], "secrets")
        self.assertEqual(len(self.c.certificate.list(covering="a.example.com")), 1)
        self.assertEqual(len(self.c.certificate.list(issuer="lets-encrypt")), 1)
        self.assertEqual(self.c.certificate.update(cert, name="a2").name, "a2")
        self.assertEqual(self.c.certificate.get(cert).id, cert.id)
        self.c.certificate.remove(cert)
        self.c.certificate.remove(given)
        self.assertEqual(self.c.certificate.list(), [])

    def test_certificate_ready_failed_raises(self):
        fake = FakeTransport({("Certificate", "Ready"): lambda r: {
            "id": r["certificate"], "hostnames": [], "source": "issuer",
            "issuer": {"issuer": "x"}, "state": "STATE_FAILED",
            "why": "dns did not answer"}})
        client = connect(transport=fake)
        with self.assertRaises(VirtaxError) as ctx:
            client.certificate.ready("crt_abc")
        self.assertEqual(ctx.exception.code, "not-issued")

    def test_guest_and_host_services(self):
        self.fake.guest_services["metrics"] = {
            "name": "metrics", "hooks": ["HOOK_BEFORE_CAPTURE"],
            "image": "docker.io/library/metrics:1", "command": ["/bin/metrics"],
            "keeps": "/var/lib/metrics"}
        self.fake.host_services["billing"] = {
            "name": "billing", "at": "10.0.0.9:9000", "image": "billing:1",
            "command": ["/bin/billing"], "config": '{"plan": "free"}',
            "variables": {"MODE": {"text": "test"}}}
        guest = self.c.guest_service.get("metrics")
        self.assertEqual(guest.hooks, ["before-capture"])
        self.assertEqual(len(self.c.guest_service.list()), 1)
        host = self.c.host_service.get("billing")
        self.assertEqual(host.address, "10.0.0.9:9000")
        self.assertEqual(host.config, {"plan": "free"})
        self.assertEqual(host.env, {"MODE": "test"})
        self.assertEqual(len(self.c.host_service.list()), 1)

    def test_access_flow_and_keys(self):
        self.assertEqual(self.c.access.provider(), "https://id.example.com")
        begun = self.c.access.begin()
        session = self.c.access.finish(begun["attempt"], "https://cb.example.com")
        self.assertEqual(session.person.email, "fake@example.com")
        pairing = self.c.access.pair(what="cli")
        self.assertEqual(self.c.access.pairing(pairing["code"])["what"],
                         "fake pairing")
        self.c.access.approve(pairing["code"])
        self.assertTrue(self.c.access.paired(pairing["pairing"]).token)
        me = self.c.access.me()
        self.assertEqual(me["with"], "session")
        made = self.c.access.create_key(
            name="ci", expires=datetime(2027, 1, 1, tzinfo=timezone.utc))
        req = self.last("Access", "CreateKey")
        self.assertEqual(req["expires"]["seconds"], 1798761600)
        self.assertTrue(made["secret"])
        key = made["key"]
        self.assertEqual(self.c.access.get_key(key).name, "ci")
        self.assertEqual(len(self.c.access.list_keys()), 1)
        self.assertEqual(self.c.access.update_key(key, name="ci2").name, "ci2")
        self.c.access.revoke_key(key)
        self.assertEqual(self.c.access.list_keys(), [])
        self.c.access.sign_out()

    def test_node_and_cluster(self):
        nodes = self.c.node.list()
        self.assertEqual([n.kind for n in nodes], ["control", "worker", "ingress"])
        self.assertTrue(nodes[0].leading)
        self.assertEqual(len(self.c.node.list(kind="worker")), 1)
        self.assertEqual(self.c.node.get("ctl-0").kind, "control")
        self.assertEqual(self.c.node.get("worker-0").usage["cpus"], 4)
        self.assertEqual([m.id for m in self.c.node.machines("worker-0")],
                         [self.machine.id])
        joined = self.c.node.join(kind="worker", name="worker-1", at="10.0.0.9")
        req = self.last("Cluster", "Join")
        self.assertEqual(req, {"node": {"worker": {"name": "worker-1",
                                                   "at": "10.0.0.9"}}})
        self.assertEqual(joined.membership, "serving")
        self.assertEqual(self.c.node.exclude("worker-1").placement, "excluded")
        self.assertEqual(self.c.node.include("worker-1").placement, "included")
        self.assertEqual(self.c.node.drain("worker-1").membership, "drained")
        self.assertEqual(self.c.node.undrain("worker-1").membership, "serving")
        self.c.node.leave("worker-1")
        with self.assertRaises(VirtaxError):
            self.c.node.get("worker-1")
        self.assertEqual(self.c.cluster.leader().name, "ctl-0")
        self.assertEqual(list(self.c.cluster.leadership())[0].name, "ctl-0")
        version = self.c.cluster.version()
        self.assertEqual((version.build, version.rules), ("fake-1", 8))
        self.assertEqual(self.c.cluster.pool().volumes[0]["volume"], "pool-0")
        totals = self.c.cluster.totals()
        self.assertEqual((totals.workers, totals.machines), (1, 1))
        self.assertEqual(totals.by_architecture[0]["architecture"], "x86-64")

    def test_events_watch_filters_and_skips_unknown(self):
        self.c.machine.capture(self.machine, wait=True)
        self.fake._event("changed", {"of": "OF_MACHINE", "id": self.machine.id})
        events = list(self.c.events.watch(follow=False))
        whats = [e.what for e in events]
        self.assertIn("machine-created", whats)
        self.assertIn("point-captured", whats)
        self.assertNotIn("changed", whats)
        req = self.last("Cluster", "Events")
        self.assertEqual(req, {"follow": False})
        mine = list(self.c.events.watch(machine=self.machine, follow=False))
        self.assertTrue(all(e.machine == self.machine.id or e.of == self.machine.id
                            for e in mine))
        after = list(self.c.events.watch(after=events[-1].at, follow=False))
        self.assertEqual(after, [])

    def test_usage_reports(self):
        reporting = self.c.usage_reports.get()
        self.assertFalse(reporting.sent)
        self.assertEqual(reporting.because, "no-cluster-id")
        self.assertEqual(reporting.next.machines, 1)
        self.assertEqual(reporting.next.license, {"state": "none"})


class AsyncNamespaceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fake = InMemoryControl()
        self.c = aconnect(transport=AsyncFakeTransport(self.fake))

    async def test_async_ingress_secret_cluster(self):
        c = self.c
        self.assertEqual((await c.range.get("ports")).use, "ports")
        port = await c.port.allocate(range="ports", protocol="tcp", name="web")
        self.assertEqual(port.protocol, "tcp")
        host = await c.host.create(hostname="a.example.com",
                                   certificate={"issuer": "cluster-ca"})
        self.assertTrue((await c.host.ready(host)).ready)
        zone = await c.zone.create(domain="example.com")
        zone = await c.zone.set(zone, name="a", kind="aaaa", values=["::1"])
        self.assertEqual(zone.records[0].kind, "aaaa")
        gw = await c.gateway.create(range="ports")
        key = await c.gateway.authorize(gw, "ssh-ed25519 AAAA")
        await c.gateway.revoke(gw, key)
        store = await c.secret.create_store(secrets={"pw": "x"})
        self.assertEqual((await c.secret.get(c.secret.ref(store, "pw"))).name, "pw")
        cred = await c.registry.create(registry="ghcr.io", username="u",
                                       password="pw")
        self.assertEqual(cred.registry, "ghcr.io")
        cert = await c.certificate.issue(hostnames=["a.example.com"],
                                         issuer="cluster-ca")
        self.assertEqual((await c.certificate.ready(cert)).state, "issued")
        self.assertTrue((await c.issuer.get("cluster-ca")).default)
        self.assertEqual(await c.guest_service.list(), [])
        self.assertEqual(await c.host_service.list(), [])
        self.assertEqual((await c.access.me())["with"], "session")
        made = await c.access.create_key(name="ci")
        await c.access.revoke_key(made["key"])
        self.assertEqual(len(await c.node.list(kind="worker")), 1)
        self.assertEqual((await c.cluster.leader()).name, "ctl-0")
        self.assertEqual((await c.cluster.totals()).workers, 1)
        self.assertEqual([n.name async for n in c.cluster.leadership()],
                         ["ctl-0"])
        self.assertEqual((await c.usage_reports.get()).because, "no-cluster-id")

    async def test_async_events_and_node_drain(self):
        c = self.c
        image = await c.image.oci("docker.io/library/alpine:3.20")
        machine = await c.machine.create(from_=image, wait=True, timeout=5)
        events = [e async for e in c.events.watch(machine=machine, follow=False)]
        self.assertEqual([e.what for e in events], ["machine-created"])
        joined = await c.node.join(kind="ingress", name="ingress-1",
                                   at="10.0.0.10")
        self.assertEqual(joined.kind, "ingress")
        drained = await c.node.drain("ingress-1")
        self.assertEqual(drained.membership, "drained")
        self.assertEqual([m.id for m in await c.node.machines("worker-0")],
                         [machine.id])


if __name__ == "__main__":
    unittest.main()
