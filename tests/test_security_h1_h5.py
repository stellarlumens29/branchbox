"""H1/H5 security regressions.

H1: leader following must never redirect the Bearer token to an
unknown-but-reachable address; only already-known addresses (and TLS
endpoints never follow at all).
H5: raw SDK egress/ingress must not fail open -- CIDRs validated and
canonicalised, allow lists closed with deny catch-alls, unstated
egress defaults to False, ingress allow() requires explicit blocks.
"""
import asyncio
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from virtax import aconnect, connect
from virtax.convert import (address_blocks_in, device_in, egress_in,
                            net_device)
from virtax.testing import AsyncFakeTransport, InMemoryControl
from virtax.transport import (AsyncGrpcTransport, GrpcTransport,
                              choose_leader, parse_endpoint)


def rules_of(wire):
    return wire["rules"]["rules"]


class LeaderRedirectTest(unittest.TestCase):
    answer = {"leader": "ctl-1", "controls": [
        {"name": "ctl-0", "at": "10.0.0.1"},
        {"name": "ctl-1", "at": "10.0.0.2"}]}

    def test_unknown_reachable_never_followed(self):
        consulted = []
        chosen = choose_leader(
            self.answer, ["10.0.0.1"], lambda at: [at],
            lambda a: consulted.append(a) or True)
        self.assertIsNone(chosen)
        self.assertEqual(consulted, [])  # reachable_fn never consulted

    def test_known_followed_and_trusted_spelling_returned(self):
        answer = {"leader": "ctl-1",
                  "controls": [{"name": "ctl-1", "at": "ctl-1.internal"}]}
        chosen = choose_leader(answer, ["fd00::1"],
                               lambda at: ["fd00:0:0:0:0:0:0:1"])
        self.assertEqual(chosen, "fd00::1")

    def test_attacker_hostname_resolving_unknown_refused(self):
        answer = {"leader": "evil",
                  "controls": [{"name": "evil", "at": "evil.example"}]}
        self.assertIsNone(choose_leader(
            answer, ["10.0.0.1"], lambda at: ["203.0.113.66"]))

    def test_malformed_answers_fail_closed(self):
        resolve = lambda at: [at]  # noqa: E731
        for bad in (None, [], {"leader": 7, "controls": []},
                    {"leader": "x", "controls": "nope"},
                    {"leader": "x", "controls": [{"name": "x"}]},
                    {"leader": "x",
                     "controls": [{"name": "x", "at": "a/b"}]},
                    {"leader": "x",
                     "controls": [{"name": "x", "at": " 10.0.0.1"}]},
                    {"leader": "x",
                     "controls": [{"name": "y", "at": "10.0.0.1"}]}):
            self.assertIsNone(choose_leader(bad, ["10.0.0.1"], resolve),
                              bad)

    def test_tls_transports_never_follow(self):
        for cls in (GrpcTransport, AsyncGrpcTransport):
            transport = object.__new__(cls)
            transport.endpoint = parse_endpoint("https://api.example.com")
            self.assertTrue(transport.endpoint.tls)
            # No _state/_channels set: any follow attempt would raise
            # AttributeError instead of returning quietly.
            if cls is AsyncGrpcTransport:
                asyncio.run(transport.find_leader())
            else:
                transport.find_leader()


class RawEgressTest(unittest.TestCase):
    def test_allow_list_closed_with_deny_catchalls(self):
        wire = egress_in([{"action": "allow", "to": "203.0.113.0/24",
                           "ports": [443]}])
        self.assertEqual(
            [(r["action"], r["to"]) for r in rules_of(wire)],
            [("ACTION_ALLOW", "203.0.113.0/24"),
             ("ACTION_DENY", "0.0.0.0/0"),
             ("ACTION_DENY", "::/0")])
        for deny in rules_of(wire)[1:]:
            self.assertEqual(deny["ports"],
                             [{"ports": {"from": 1, "to": 65535}}])
            self.assertNotIn("protocol", deny)

    def test_existing_catchalls_not_duplicated_partial_completed(self):
        closed = egress_in([
            {"action": "allow", "to": "203.0.113.0/24", "ports": [443]},
            {"action": "deny", "to": "0.0.0.0/0",
             "ports": [{"from": 1, "to": 32767}, {"from": 32768, "to": 65535}]},
            {"action": "deny", "to": "::/0", "ports": [{"from": 1, "to": 65535}]}])
        self.assertEqual(len(rules_of(closed)), 3)
        partial = egress_in([
            {"action": "allow", "to": "203.0.113.0/24", "ports": [443]},
            {"action": "deny", "to": "0.0.0.0/0", "protocol": "tcp",
             "ports": [{"from": 1, "to": 65535}]}])
        # tcp-only catch-all does not close udp/v6: both appended.
        self.assertEqual([r["to"] for r in rules_of(partial)[2:]],
                         ["0.0.0.0/0", "::/0"])

    def test_allow_after_catchall_reclosed(self):
        wire = egress_in([
            {"action": "deny", "to": "0.0.0.0/0",
             "ports": [{"from": 1, "to": 65535}]},
            {"action": "deny", "to": "::/0",
             "ports": [{"from": 1, "to": 65535}]},
            {"action": "allow", "to": "203.0.113.0/24", "ports": [443]}])
        self.assertEqual([r["action"] for r in rules_of(wire)[3:]],
                         ["ACTION_DENY", "ACTION_DENY"])

    def test_deny_only_and_bool_unchanged(self):
        wire = egress_in([{"action": "deny", "to": "10.0.0.0/8",
                           "ports": [22]}])
        self.assertEqual(len(rules_of(wire)), 1)
        self.assertEqual(egress_in(True), {"everything": True})
        self.assertEqual(egress_in(False), {"everything": False})

    def test_cidr_validated_and_canonicalised(self):
        with self.assertRaises(ValueError):
            egress_in([{"action": "Allow", "to": "203.0.113.10/24",
                        "ports": 443}])
        wire = egress_in([{"action": "Allow", "to": "203.0.113.0/24",
                           "ports": 443}])
        self.assertEqual(rules_of(wire)[0]["to"], "203.0.113.0/24")
        self.assertEqual(rules_of(wire)[0]["ports"], [{"port": 443}])
        wire = egress_in([{"action": "deny", "to": "1.1.1.1",
                           "ports": [53]}])
        self.assertEqual(rules_of(wire)[0]["to"], "1.1.1.1/32")
        for bad_to in ("evil.example", "10.0.0.0/33", "10.0.0.0/-1",
                       " 10.0.0.0/8", "10.0.0.0/8 ", "", None, 0,
                       "fe80::1%eth0/64", "10.0.0.0/8;rm", ["10.0.0.0/8"]):
            with self.assertRaises(ValueError, msg=repr(bad_to)):
                egress_in([{"action": "allow", "to": bad_to,
                            "ports": [443]}])

    def test_unstated_egress_defaults_false(self):
        for device in (net_device("net_1"),
                       net_device("net_1", egress=None),
                       {"kind": "net", "name": "main", "network": "net_1"},
                       {"kind": "net", "name": "main", "network": "net_1",
                        "egress": None}):
            wire = device_in(device)
            self.assertEqual(wire["net"]["egress"],
                             {"everything": False}, device)
        wire = device_in(net_device("net_1", egress=True))
        self.assertEqual(wire["net"]["egress"], {"everything": True})

    def test_raw_sdk_create_and_set_egress_wire(self):
        fake = InMemoryControl()
        c = connect(transport=fake)
        network = c.network.create()
        image = c.image.oci("docker.io/library/alpine:3.20")
        machine = c.machine.create(
            from_=image, devices=[c.machine.net(network)],
            wait=True, timeout=5)
        create_req = [r for s, m, r in fake.calls
                      if (s, m) == ("Machine", "Create")][-1]
        net = create_req["devices"][0]["net"]
        self.assertEqual(net["egress"], {"everything": False})
        with self.assertRaises(ValueError):
            c.machine.set_egress(machine, "main", [
                {"action": "allow", "to": "not-a-cidr", "ports": [443]}])
        c.machine.set_egress(machine, "main", [
            {"action": "allow", "to": "203.0.113.0/24", "ports": [443]}])
        req = [r for s, m, r in fake.calls
               if (s, m) == ("Machine", "Egress")][-1]
        self.assertEqual(len(rules_of(req["egress"])), 3)
        c.machine.add_net(machine, network=network, name="extra")
        plug = [r for s, m, r in fake.calls
                if (s, m) == ("Machine", "Plug")][-1]
        self.assertEqual(plug["device"]["net"]["egress"],
                         {"everything": False})


class IngressAllowTest(unittest.TestCase):
    def test_address_blocks_fail_closed_and_canonical(self):
        with self.assertRaises(ValueError):
            address_blocks_in(["10.0.0.1/8"])
        self.assertEqual(address_blocks_in(["10.0.0.0/8"]),
                         {"from": {"blocks": ["10.0.0.0/8"]}})
        for bad in (None, [], "10.0.0.0/8", b"10.0.0.0/8", 7,
                    ["evil.example"], ["10.0.0.0/33"], [None], [""]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                address_blocks_in(bad)

    def test_allow_requires_explicit_blocks_sync(self):
        fake = InMemoryControl()
        c = connect(transport=fake)
        image = c.image.oci("docker.io/library/alpine:3.20")
        machine = c.machine.create(from_=image, wait=True, timeout=5)
        port = c.port.allocate(range="ports", protocol="tcp",
                               from_=["192.0.2.0/24"],
                               to={"machine": machine, "net": "main",
                                   "port": 80})
        gw = c.gateway.create(range="ports", to=machine,
                              from_=["192.0.2.0/24"])
        host = c.host.create(hostname="app.example.com")
        for allow, target in ((c.port.allow, port),
                              (c.gateway.allow, gw),
                              (c.host.allow, host)):
            for bad in (None, [], "10.0.0.0/8", ["nope"]):
                with self.assertRaises(ValueError):
                    allow(target, bad)
            self.assertEqual(allow(target, ["192.0.2.0/24"]).from_,
                             ["192.0.2.0/24"])

    def test_allow_requires_explicit_blocks_async(self):
        async def run():
            fake = InMemoryControl()
            c = aconnect(transport=AsyncFakeTransport(fake))
            image = await c.image.oci("docker.io/library/alpine:3.20")
            machine = await c.machine.create(from_=image, wait=True,
                                             timeout=5)
            port = await c.port.allocate(
                range="ports", protocol="tcp",
                from_=["192.0.2.0/24"],
                to={"machine": machine, "net": "main", "port": 80})
            for bad in (None, [], "10.0.0.0/8"):
                with self.assertRaises(ValueError):
                    await c.port.allow(port, bad)
            self.assertEqual(
                (await c.port.allow(port, ["192.0.2.0/24"])).from_,
                ["192.0.2.0/24"])
        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
