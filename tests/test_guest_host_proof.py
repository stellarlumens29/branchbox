"""Guest/host live-slot proof: pure helpers + verifier failure modes.

The live run needs a cluster whose config declares the two services
(docs/GUEST_HOST_PROOF.md); everything that decides pass/fail is
tested here first, including a fake-client run of the whole client
verifier, so a measured run's verdict logic is already verified
before it ever runs for real. The verifier is fail-closed: exit 0
only when every leg is exactly True, cleanup included.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import unittest
from types import SimpleNamespace

PATH = pathlib.Path(__file__).parent.parent / "examples" / \
    "guest_host_live_slot.py"
spec = importlib.util.spec_from_file_location("guest_host_live_slot", PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

MACHINE = "mch_proof1"
ENVELOPE = {"self": "10.64.0.2",
            "whois": {"address": "10.64.0.2", "machine": MACHINE,
                      "found": True}}


class PureHelperTests(unittest.TestCase):
    def test_echo_exact(self):
        self.assertEqual(mod.echo_handler(mod.PING), mod.PONG)
        self.assertEqual(mod.echo_handler(b""), b"branchbox-pong:")
        self.assertEqual(mod.echo_handler(b"\x00\xff"),
                         b"branchbox-pong:\x00\xff")

    def test_contract_records_and_caps(self):
        c = mod.EchoContract()
        c.init(config={"proof": True}, machine="mch_x", why="started")
        c.hook(moment="before-capture")
        self.assertEqual(len(c.events), 2)
        for i in range(mod.EchoContract.MAX_EVENTS + 50):
            c.hook(moment=f"hook-{i}")
        self.assertEqual(len(c.events), mod.EchoContract.MAX_EVENTS)
        self.assertEqual(c.events[-1]["hook"],
                         f"hook-{mod.EchoContract.MAX_EVENTS + 49}")

    def test_names_and_hooks(self):
        self.assertEqual(mod.GUEST_NAME, "branchbox-echo")
        self.assertEqual(mod.HOST_NAME, "branchbox-whois")
        self.assertEqual(mod.HOOKS, ("before-capture",
                                     "after-start-from-point",
                                     "after-wake"))

    def test_evaluate_all_true_passes(self):
        verdict = mod.evaluate({leg: True for leg in mod.LEGS})
        self.assertEqual(verdict, {"passed": True, "failed_legs": []})

    def test_evaluate_fails_closed(self):
        for leg in mod.LEGS:
            for bad in (False, None, 1, "yes"):
                result = {name: True for name in mod.LEGS}
                result[leg] = bad
                verdict = mod.evaluate(result)
                self.assertFalse(verdict["passed"], (leg, bad))
                self.assertEqual(verdict["failed_legs"], [leg])
            result = {name: True for name in mod.LEGS if name != leg}
            self.assertEqual(mod.evaluate(result)["failed_legs"], [leg])
        self.assertFalse(mod.evaluate({})["passed"])

    def test_parse_mode(self):
        self.assertEqual(mod.parse_mode([]), ("client", []))
        self.assertEqual(mod.parse_mode(["client"]), ("client", []))
        self.assertEqual(mod.parse_mode(["guest", "/run/g.sock"]),
                         ("guest", ["/run/g.sock"]))
        self.assertEqual(
            mod.parse_mode(["host", "--listen=10.64.0.10:80"]),
            ("host", ["--listen=10.64.0.10:80"]))
        # A typo must never silently become a client run.
        with self.assertRaises(ValueError):
            mod.parse_mode(["guestt"])
        with self.assertRaises(ValueError):
            mod.parse_mode(["client", "--fast"])

    def test_parse_host_at(self):
        self.assertEqual(mod.parse_host_at("10.64.0.10"),
                         ("10.64.0.10", 80))
        self.assertEqual(mod.parse_host_at("10.64.0.10:8080"),
                         ("10.64.0.10", 8080))
        for bad in ("", "whois.internal", "10.64.0.10:0",
                    "10.64.0.10:65536", "10.64.0.10:http",
                    "10.64.0.10';import os#", "[::1]:80", "999.0.0.1"):
            with self.assertRaises(ValueError, msg=bad):
                mod.parse_host_at(bad)

    def test_parse_listen(self):
        self.assertEqual(mod.parse_listen("10.64.0.10:8080"),
                         ("10.64.0.10", 8080))
        self.assertEqual(mod.parse_listen("10.64.0.10"),
                         ("10.64.0.10", 80))
        self.assertEqual(mod.parse_listen(":8080"), ("0.0.0.0", 8080))
        self.assertEqual(mod.parse_listen("[::1]:8080"), ("::1", 8080))
        for bad in ("", "10.64.0.10:http", "10.64.0.10:0",
                    "10.64.0.10:70000"):
            with self.assertRaises(ValueError, msg=bad):
                mod.parse_listen(bad)

    def test_proof_settings(self):
        settings = mod.proof_settings({})
        self.assertEqual(settings["host_ip"], "10.64.0.10")
        self.assertEqual(settings["host_port"], 80)
        self.assertGreater(settings["overall_timeout"], 0)
        settings = mod.proof_settings({
            "BRANCHBOX_HOST_AT": "10.64.0.99:9000",
            "BRANCHBOX_PROOF_TIMEOUT": "120",
            "BRANCHBOX_PROOF_IMAGE": "10.0.2.15:5000/branchbox-proof@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})
        self.assertEqual((settings["host_ip"], settings["host_port"]),
                         ("10.64.0.99", 9000))
        self.assertEqual(settings["overall_timeout"], 120.0)
        self.assertEqual(settings["image"], "10.0.2.15:5000/branchbox-proof@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        # Probe machine boots public python, never proof image.
        self.assertEqual(settings["probe_image"],
                         "docker.io/library/python:3.12-slim")
        for env in ({"BRANCHBOX_PROOF_TIMEOUT": "soon"},
                    {"BRANCHBOX_PROOF_TIMEOUT": "0"},
                    {"BRANCHBOX_PROOF_RPC_TIMEOUT": "-5"},
                    {"BRANCHBOX_PROOF_READY_TIMEOUT": "inf"},
                    {"BRANCHBOX_PROOF_TIMEOUT": "nan"},
                    {"BRANCHBOX_HOST_AT": "not-an-ip"},
                    # Address mismatch: cluster pulls the image,
                    # loopback points each worker at itself.
                    {"BRANCHBOX_PROOF_IMAGE":
                     "localhost:5000/branchbox-proof:7"},
                    {"BRANCHBOX_PROOF_IMAGE":
                     "127.0.0.1:5000/branchbox-proof:7"},
                    # Mutable tag: unauthenticated registry could
                    # swap it after verification; digest pin only.
                    {"BRANCHBOX_PROOF_IMAGE":
                     "10.0.2.15:5000/branchbox-proof:8"}):
            with self.assertRaises(ValueError, msg=str(env)):
                mod.proof_settings(env)

    def test_whois_response(self):
        machine = SimpleNamespace(id=MACHINE)
        status, body = mod.whois_response(
            "/whois?address=10.64.0.2", lambda a: machine)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body),
                         {"address": "10.64.0.2", "machine": MACHINE,
                          "machine_name": None, "found": True,
                          "via": "who-is"})
        # dict / bare-string who_is shapes normalize too
        for shape in ({"id": MACHINE, "name": "proof-1"}, MACHINE):
            status, body = mod.whois_response(
                "/whois?address=10.64.0.2", lambda a, s=shape: s)
            self.assertEqual(json.loads(body)["machine"], MACHINE)
        status, body = mod.whois_response(
            "/whois?address=10.64.0.9", lambda a: None)
        self.assertEqual((status, json.loads(body)["found"]),
                         (200, False))
        self.assertEqual(
            mod.whois_response("/whois", lambda a: machine)[0], 400)
        self.assertEqual(
            mod.whois_response("/other?address=x",
                               lambda a: machine)[0], 404)

        def boom(address):
            raise RuntimeError("worker socket gone")

        status, body = mod.whois_response("/whois?address=10.64.0.2",
                                          boom)
        self.assertEqual(status, 500)
        payload = json.loads(body)
        self.assertIs(payload["found"], False)
        self.assertIn("worker socket gone", payload["error"])

    def test_whois_rst_fallback_machine_list(self):
        # proof97: who_is RST -> machine.list address lookup,
        # error recorded, via labelled machine-list.
        def rst(address):
            raise ConnectionResetError("connection reset by peer")
        machine = SimpleNamespace(
            id=MACHINE, name="proof",
            devices=[{"net": {"name": "main",
                              "address": "10.64.0.2"}}])
        other = SimpleNamespace(
            id="mch_other", devices=[{"net": {"address": "10.64.0.9"}}])
        client = SimpleNamespace(machine=SimpleNamespace(
            list=lambda: [other, machine]))
        status, body = mod.whois_response(
            "/whois?address=10.64.0.2", rst,
            fallback=lambda a: mod.machine_list_lookup(client, a))
        payload = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(payload["machine"], MACHINE)
        self.assertEqual(payload["via"], "machine-list")
        self.assertIn("reset", payload["who_is_error"])
        # no address match -> found false, still labelled
        status, body = mod.whois_response(
            "/whois?address=10.64.0.7", rst,
            fallback=lambda a: mod.machine_list_lookup(client, a))
        self.assertIs(json.loads(body)["found"], False)
        # fallback also failing -> 500 both errors recorded
        def fb_boom(a):
            raise RuntimeError("list unavailable")
        status, body = mod.whois_response(
            "/whois?address=10.64.0.2", rst, fallback=fb_boom)
        payload = json.loads(body)
        self.assertEqual(status, 500)
        self.assertIn("reset", payload["who_is_error"])
        self.assertIn("list unavailable", payload["fallback_error"])

    def test_probe_script(self):
        script = mod.probe_script("10.64.0.10", 8080, 10)
        compile(script, "<probe>", "exec")  # syntactically valid
        self.assertIn("10.64.0.10", script)
        self.assertIn("8080", script)
        self.assertIn("getsockname", script)
        for bad in ("whois.internal", "10.64.0.10';evil#"):
            with self.assertRaises(ValueError, msg=bad):
                mod.probe_script(bad, 80, 10)
        with self.assertRaises(ValueError):
            mod.probe_script("10.64.0.10", 0, 10)
        with self.assertRaises(ValueError):
            mod.probe_script("10.64.0.10", 80, float("nan"))

    def test_parse_probe_reply_strict(self):
        ok = mod.parse_probe_reply(json.dumps(ENVELOPE),
                                   expected_machine=MACHINE)
        self.assertEqual(ok, ENVELOPE)
        # Regression: the old '"found" in output' check passed this.
        not_found = {"self": "10.64.0.2",
                     "whois": {"address": "10.64.0.2", "machine": None,
                               "found": False}}
        cases = [
            json.dumps(not_found),
            json.dumps({"self": "10.64.0.2", "whois": {
                "address": "10.64.0.2", "machine": "mch_other",
                "found": True}}),
            json.dumps({"self": "10.64.0.2", "whois": {
                "address": "10.64.0.7", "machine": MACHINE,
                "found": True}}),
            json.dumps({"whois": ENVELOPE["whois"]}),
            "found " + json.dumps(ENVELOPE),
            "not json at all",
            "",
        ]
        for text in cases:
            self.assertIsNone(
                mod.parse_probe_reply(text, expected_machine=MACHINE),
                text)

    def test_client_fallback_proof135(self):
        # proof135: whois 500 RST body parsed, client verifies
        # self via machine.list exact address + expected id.
        body = {"candidates": [{"self": "10.64.0.2", "port": 80,
                "whois": {"address": "10.64.0.2", "machine": None,
                          "found": False,
                          "who_is_error": "VirtaxError: RST_STREAM"}}]}
        machine = SimpleNamespace(
            id=MACHINE, devices=[{"net": {"address": "10.64.0.2"}}])
        client = SimpleNamespace(machine=SimpleNamespace(
            list=lambda: [machine]))
        env = mod.client_fallback_envelope(
            json.dumps(body), expected_machine=MACHINE,
            client=client, declared_port=80)
        self.assertEqual(env["whois"]["via"], "machine-list-client")
        self.assertEqual(env["whois"]["machine"], MACHINE)
        # Wrong machine / no who_is_error never passes.
        other = SimpleNamespace(
            id="mch_other", devices=[{"net": {"address": "10.64.0.2"}}])
        client2 = SimpleNamespace(machine=SimpleNamespace(
            list=lambda: [other]))
        self.assertIsNone(mod.client_fallback_envelope(
            json.dumps(body), expected_machine=MACHINE, client=client2))
        body["candidates"][0]["whois"].pop("who_is_error")
        self.assertIsNone(mod.client_fallback_envelope(
            json.dumps(body), expected_machine=MACHINE, client=client))
        # Probe script parses HTTPError body (500 whois JSON).
        self.assertIn("HTTPError", mod.probe_script("10.64.0.10", 80, 10))

    def test_retry_until(self):
        clock = FakeClock()
        outcomes = iter([(False, "a"), (False, "b"), (True, "c")])
        ok, attempts, detail = mod._retry_until(
            60, lambda: next(outcomes), now=clock.now,
            sleep=clock.sleep)
        self.assertEqual((ok, attempts, detail), (True, 3, "c"))

        clock = FakeClock()
        ok, attempts, detail = mod._retry_until(
            5, lambda: (False, "never"), now=clock.now,
            sleep=clock.sleep)
        self.assertFalse(ok)
        self.assertEqual(attempts, 4)  # t=0,2,4,5 then deadline
        self.assertEqual(detail, "never")


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


class FakeClient:
    """Configurable stand-in for the SDK client; records calls."""

    def __init__(self, **knobs):
        self.knobs = knobs
        self.calls = []
        self.removed = False
        self.removed_ids = set()
        self.create_count = 0
        outer = self

        class GuestNS:
            def list(self):
                outer.calls.append("guest.list")
                if outer.knobs.get("guest_list_error"):
                    raise RuntimeError("guest list unavailable")
                return outer.knobs.get("guests", [SimpleNamespace(
                    name=mod.GUEST_NAME, hooks=list(mod.HOOKS))])

        class HostNS:
            def list(self):
                outer.calls.append("host.list")
                return outer.knobs.get("hosts", [SimpleNamespace(
                    name=mod.HOST_NAME, address="10.64.0.10")])

        class ImageNS:
            def oci(self, reference):
                outer.calls.append(("image.oci", reference))
                return SimpleNamespace(reference=reference)

        class MachineNS:
            def list(self, name=None):
                outer.calls.append(("machine.list", name))
                return outer.knobs.get("existing", [])

            def create(self, **kwargs):
                outer.calls.append(("machine.create", kwargs))
                if outer.knobs.get("create_error"):
                    raise RuntimeError("no capacity")
                outer.create_count += 1
                return SimpleNamespace(
                    id=MACHINE if outer.create_count == 1
                    else f"{MACHINE}-{outer.create_count}")

            def net(self, network, **kwargs):
                outer.calls.append(("machine.net", network))
                return SimpleNamespace(kind="net", network=network)

            def add_service(self, machine, service, config=None):
                outer.calls.append(
                    ("machine.add_service", machine, service, config))
                if outer.knobs.get("add_service_error"):
                    raise RuntimeError("guest service refused")
                fails = outer.knobs.get("add_service_failures", 0)
                if fails:
                    outer.knobs["add_service_failures"] = fails - 1
                    raise RuntimeError(
                        "the machine's worker, or init in the "
                        "machine, does not answer")

            def service(self, machine, service):
                outer.calls.append(("machine.service", machine, service))
                replies = outer.knobs.get("echo_replies", [mod.PONG])

                class Channel:
                    def unary(self, method, request, timeout=None):
                        outer.calls.append(("unary", method, request,
                                            timeout))
                        reply = replies.pop(0) if len(replies) > 1 \
                            else replies[0]
                        if isinstance(reply, Exception):
                            raise reply
                        return reply

                return Channel()

            def logs(self, machine, tail=None):
                outer.calls.append(("machine.logs", machine, tail))
                return [SimpleNamespace(text="guest serving"),
                        SimpleNamespace(text="host serving")]

            def exec(self, machine, command, timeout=None):
                outer.calls.append(("machine.exec", machine, command,
                                    timeout))
                if outer.knobs.get("exec_error"):
                    raise RuntimeError("exec channel closed")
                if command == ["/bin/true"]:
                    fails = outer.knobs.get("init_exec_failures", 0)
                    if fails:
                        outer.knobs["init_exec_failures"] = fails - 1
                        raise RuntimeError(
                            "the machine's worker, or init in "
                            "the machine, does not answer")
                    return SimpleNamespace(code=0, text="",
                                           errors=b"")
                # The diag reader is a second, distinct exec: it
                # gets the diag envelope, never the whois one.
                if len(command) > 2 and \
                        "branchbox-guest-diag" in command[2]:
                    return SimpleNamespace(
                        code=0,
                        text=outer.knobs.get("diag_text", json.dumps({
                            "guest": None, "host": None,
                            "layout": {}})),
                        errors=b"")
                return SimpleNamespace(
                    code=outer.knobs.get("exec_code", 0),
                    text=outer.knobs.get(
                        "exec_text", json.dumps(ENVELOPE)),
                    errors=outer.knobs.get("exec_errors", b""))

            def stop(self, machine, **kwargs):
                outer.calls.append(("machine.stop", machine, kwargs))
                if outer.knobs.get("stop_error"):
                    raise RuntimeError("stop timed out")

            def remove(self, machine):
                outer.calls.append(("machine.remove", machine))
                if outer.knobs.get("remove_error"):
                    raise RuntimeError("remove refused")
                outer.removed = True
                outer.removed_ids.add(machine)

            def get(self, machine):
                outer.calls.append(("machine.get", machine))
                if machine in outer.removed_ids and not outer.knobs.get("still_there"):
                    raise RuntimeError("missing")
                return SimpleNamespace(id=machine, phase="running")

        class NetworkNS:
            def create(self, name=None):
                outer.calls.append(("network.create", name))
                if outer.knobs.get("network_create_error"):
                    raise RuntimeError("no network capacity")
                return SimpleNamespace(id="net-proof")

            def remove(self, network):
                outer.calls.append(("network.remove", network))
                if outer.knobs.get("network_remove_error"):
                    raise RuntimeError("network remove refused")

        self.network = NetworkNS()
        self.guest_service = GuestNS()
        self.host_service = HostNS()
        self.image = ImageNS()
        self.machine = MachineNS()

    def called(self, name):
        return [c for c in self.calls
                if c == name or (isinstance(c, tuple) and c[0] == name)]


LAST_SHORT = ""


def run_verifier(client, env=None):
    global LAST_SHORT
    clock = FakeClock()
    env = {"BRANCHBOX_PROOF_READY_TIMEOUT": "5", **(env or {})}
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = mod.run_client(client, env=env, now=clock.now,
                              sleep=clock.sleep)
    lines = [line for line in out.getvalue().splitlines() if line]
    # Short classified line first, then the full JSON line.
    assert len(lines) == 2, lines
    assert lines[0].startswith("BRANCHBOX-PROOF-RESULT "), lines[0]
    assert lines[1].startswith("GUEST-HOST-PROOF "), lines[1]
    LAST_SHORT = lines[0]
    return code, json.loads(lines[1].split(" ", 1)[1])


class ClientVerifierTests(unittest.TestCase):
    def test_happy_path_passes_and_cleans_up(self):
        client = FakeClient()
        code, result = run_verifier(client)
        self.assertEqual(code, 0)
        self.assertIs(result["passed"], True)
        self.assertEqual(result["failed_legs"], [])
        for leg in mod.LEGS:
            self.assertIs(result[leg], True, leg)
        self.assertEqual(result["ids"]["machine"], MACHINE)
        self.assertEqual(result["machine_address"], "10.64.0.2")
        create = client.called("machine.create")[0][1]
        self.assertTrue(create["name"].startswith(
            mod.MACHINE_NAME + "-"))
        self.assertFalse(create["wait"])  # poll phase: id/log/cleanup survive a stopped boot
        # proof97 shape: slot service at create, no attach
        self.assertEqual(create["services"],
                         [{"service": mod.GUEST_NAME,
                           "config": {"proof": True}}])
        self.assertEqual(client.called("machine.add_service"), [])
        self.assertEqual(result["guest_via"], "create")
        self.assertEqual(result["guest_attach_attempts"], 0)
        self.assertEqual(client.called("unary")[0][1:3], (mod.METHOD,
                                                          mod.PING))
        # Bounded per attempt so a still-starting guest retries
        # inside the readiness window instead of hanging it.
        self.assertEqual(client.called("unary")[0][3], 15)
        script = [c for c in client.called("machine.exec") if len(c[2])>2][0][2][2]
        self.assertIn("10.64.0.10", script)
        self.assertTrue(client.called("machine.stop"))
        self.assertTrue(client.called("machine.remove"))
        self.assertTrue(client.called("machine.get"))

    def test_guest_not_listed_creates_nothing(self):
        client = FakeClient(guests=[])
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIs(result["passed"], False)
        self.assertIn("guest_listed", result["failed_legs"])
        self.assertIs(result["cleanup"], True)
        self.assertEqual(client.called("machine.create"), [])

    def test_guest_hooks_missing_fails_listing(self):
        client = FakeClient(guests=[SimpleNamespace(
            name=mod.GUEST_NAME, hooks=["before-capture"])])
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIs(result["guest_listed"], False)
        self.assertIn("hooks", result["errors"]["guest_listed"])
        self.assertEqual(client.called("machine.create"), [])

    def test_host_address_drift_probes_listed_address(self):
        # Listed address is cluster truth; drift must not skip
        # the machine legs (wedged every run on env drift).
        client = FakeClient(hosts=[SimpleNamespace(
            name=mod.HOST_NAME, address="10.64.0.77")])
        code, result = run_verifier(client)
        self.assertEqual(code, 0, result)
        self.assertIs(result["host_listed"], True)
        self.assertIn("probing listed", result["host_address_drift"])
        script = [c for c in client.called("machine.exec") if len(c[2])>2][0][2][2]
        self.assertIn("10.64.0.77", script)

    def test_list_error_still_reports_other_leg(self):
        client = FakeClient(guest_list_error=True)
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIs(result["guest_listed"], False)
        self.assertIs(result["host_listed"], True)
        self.assertIn("guest list unavailable",
                      result["errors"]["guest_listed"])

    def test_wrong_echo_fails_but_host_leg_still_runs(self):
        client = FakeClient(echo_replies=[b"branchbox-pong:other"])
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIs(result["guest_echo"], False)
        self.assertIs(result["host_probe"], True)
        self.assertIs(result["cleanup"], True)
        self.assertGreater(result["guest_attempts"], 1)

    def test_echo_ready_after_retry_passes(self):
        client = FakeClient(echo_replies=[
            RuntimeError("guest not up yet"), mod.PONG])
        code, result = run_verifier(client)
        self.assertEqual(code, 0)
        self.assertEqual(result["guest_attempts"], 2)

    def test_echo_failure_still_probes_host(self):
        client = FakeClient(echo_replies=[
            RuntimeError("guest ping unreachable")])
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIs(result["guest_echo"], False)
        self.assertIs(result["host_probe"], True)
        self.assertIs(result["cleanup"], True)

    def test_host_found_false_fails(self):
        # Regression for the old substring check.
        text = json.dumps({"self": "10.64.0.2", "whois": {
            "address": "10.64.0.2", "machine": None, "found": False}})
        client = FakeClient(exec_text=text)
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIs(result["host_probe"], False)
        self.assertIs(result["guest_echo"], True)

    def test_host_wrong_machine_fails(self):
        text = json.dumps({"self": "10.64.0.2", "whois": {
            "address": "10.64.0.2", "machine": "mch_someone_else",
            "found": True}})
        code, result = run_verifier(FakeClient(exec_text=text))
        self.assertEqual(code, 1)
        self.assertIs(result["host_probe"], False)

    def test_probe_nonzero_exit_fails(self):
        client = FakeClient(exec_code=1,
                            exec_errors=b"Connection refused")
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIs(result["host_probe"], False)
        self.assertIn("exited 1", result["errors"]["host_probe"])

    def test_cleanup_remove_failure_fails_whole_run(self):
        client = FakeClient(remove_error=True)
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIs(result["passed"], False)
        self.assertEqual(result["failed_legs"], ["cleanup"])
        self.assertIn("remove", result["errors"]["cleanup"])

    def test_machine_still_there_after_remove_fails_cleanup(self):
        code, result = run_verifier(FakeClient(still_there=True))
        self.assertEqual(code, 1)
        self.assertEqual(result["failed_legs"], ["cleanup"])

    def test_stop_failure_but_removed_still_passes(self):
        code, result = run_verifier(FakeClient(stop_error=True))
        self.assertEqual(code, 0)
        self.assertIs(result["cleanup"], True)
        self.assertIn("stop", result["errors"]["cleanup"])

    def test_leaked_machine_does_not_wedge_new_run(self):
        # Unique per-run names: a leaked fixed-name machine
        # from a failed cleanup wedged every later run forever.
        client = FakeClient(
            existing=[SimpleNamespace(id="mch_leaked")])
        code, result = run_verifier(client)
        self.assertEqual(code, 0, result)
        create = client.called("machine.create")[0][1]
        self.assertTrue(create["name"].startswith(
            mod.MACHINE_NAME + "-"))
        self.assertNotEqual(create["name"], mod.MACHINE_NAME)

    def test_create_failure_reports_and_cleans_nothing(self):
        client = FakeClient(create_error=True)
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIn("no capacity", result["errors"]["machine_create"])
        self.assertIs(result["cleanup"], True)
        self.assertEqual(client.called("machine.stop"), [])

    def test_non_bytes_echo_reply_fails_cleanly(self):
        code, result = run_verifier(
            FakeClient(echo_replies=["branchbox-pong:branchbox-ping"]))
        self.assertEqual(code, 1)
        self.assertIs(result["guest_echo"], False)

    def test_config_error_exits_2_with_json(self):
        code, result = run_verifier(
            FakeClient(), env={"BRANCHBOX_HOST_AT": "not-an-ip"})
        self.assertEqual(code, 2)
        self.assertIs(result["passed"], False)
        self.assertIn("config", result["errors"])

    def test_main_unknown_mode_exits_2(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(mod.main(["bogus"]), 2)
            self.assertEqual(mod.main(["client", "extra"]), 2)


if __name__ == "__main__":
    unittest.main()


class GuestInitIntegrationTests(unittest.TestCase):
    """30 Dec 2026 bedah: guest init unreachable was permanent
    because phase=None counted as running and add_service was
    single-shot into a not-yet-answering init."""

    def test_transient_init_recovers_and_passes(self):
        client = FakeClient(init_exec_failures=3)
        code, result = run_verifier(
            client, env={"BRANCHBOX_PROOF_READY_TIMEOUT": "30"})
        self.assertEqual(code, 0, result)
        self.assertIs(result["init_exec"], True)
        self.assertEqual(result["init_exec_streak"], 5)
        self.assertGreater(result["init_exec_attempts"], 5)
        self.assertEqual(result["guest_attach_attempts"], 0)
        self.assertIs(result["guest_echo"], True)
        self.assertIs(result["host_probe"], True)
        self.assertIs(result["cleanup"], True)

    def test_dead_init_fails_closed_without_attach(self):
        client = FakeClient(init_exec_failures=999)
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIs(result["passed"], False)
        self.assertIs(result["init_exec"], False)
        self.assertEqual(client.called("machine.add_service"), [])
        self.assertIn("untested", result["errors"]["host_probe"])
        self.assertIs(result["cleanup"], True)

    def test_missing_phase_is_not_running(self):
        client = FakeClient()
        orig_get = client.machine.get
        def get(machine):
            if machine in client.removed_ids:
                return orig_get(machine)
            return SimpleNamespace(id=machine)  # no phase at all
        client.machine.get = get
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIn("timed-out:phase-unknown",
                      result["guest_reason"])
        self.assertIs(result["cleanup"], True)

    def test_flapping_init_never_reaches_streak(self):
        # fail every 3rd preflight exec: streak resets, no pass
        client = FakeClient()
        orig_exec = client.machine.exec
        state = {"n": 0}
        def exec_(machine, command, timeout=None):
            if command == ["/bin/true"]:
                state["n"] += 1
                if state["n"] % 3 == 0:
                    raise RuntimeError("init does not answer")
            return orig_exec(machine, command, timeout=timeout)
        client.machine.exec = exec_
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIs(result["init_exec"], False)
        self.assertLess(result["init_exec_streak"], 5)


class MachineCreateExactReasonTests(unittest.TestCase):
    def test_structured_virtaxerror_code_not_redacted_slug(self):
        import sys
        sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "src"))
        from virtax.errors import fail
        err = fail("exhausted", "no-room",
                   "no worker has room " + "x" * 80,
                   phase="stopped", ended={"code": 1},
                   machine="mch_secretish")
        reason = mod.startup_reason("machine-create", err)
        self.assertEqual(
            reason,
            "machine-create:exhausted:no-room:phase-stopped:"
            "ended-code-1")
        self.assertNotIn("redacted", reason)
        self.assertNotIn("mch_secretish", reason)

    def test_stopped_boot_named_and_cleaned(self):
        client = FakeClient()
        orig_get = client.machine.get
        def get(machine):
            if machine in client.removed_ids:
                return orig_get(machine)
            return SimpleNamespace(
                id=machine, phase="stopped", ended={"code": 7})
        client.machine.get = get
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertIn("phase-stopped", result["guest_reason"])
        self.assertIn("ended-code-7", result["guest_reason"])
        self.assertIs(result["cleanup"], True)
        self.assertTrue(client.called("machine.remove"))
        self.assertEqual(result["machine_boot_attempts"], 2)


class BoxdRegressionTests(unittest.TestCase):
    """26 Dec 2026 boxd run: stock image, relative python3, 1 GiB,
    no network, add_net leak. Each fix is pinned here."""

    def test_machine_shape_network_memory_command(self):
        client = FakeClient()
        code, result = run_verifier(client)
        self.assertEqual(code, 0)
        create = client.called("machine.create")[0][1]
        self.assertEqual(create["memory"], 4 * 1024 ** 3)
        self.assertEqual(create["command"], ["/usr/local/bin/python3"])
        self.assertEqual(len(create["devices"]), 1)
        self.assertTrue(client.called("network.create"))
        self.assertEqual(client.called("network.remove"),
                         [("network.remove", "net-proof")])
        exec_cmd = [c for c in client.called("machine.exec")
                    if len(c[2]) > 2][0][2]
        self.assertEqual(exec_cmd[0], "/usr/local/bin/python3")

    def test_create_failure_removes_network_no_leak(self):
        client = FakeClient(create_error=True)
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertTrue(result["cleanup"])
        self.assertEqual(client.called("network.remove"),
                         [("network.remove", "net-proof")])

    def test_network_remove_failure_fails_cleanup(self):
        client = FakeClient(network_remove_error=True)
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertFalse(result["cleanup"])


class WorkerInitDiagnosisTests(unittest.TestCase):
    """Guest echo / host probe worker-init fixes: bind race,
    probe error envelope, diagnostics, Dockerfile PYTHONPATH."""

    def test_bind_retries_then_succeeds(self):
        made = []

        class Flaky:
            def __init__(self, addr, handler):
                made.append(addr)
                if len(made) < 3:
                    raise OSError(99, "Cannot assign requested address")
        server, bound = mod.bind_host_server(
            Flaky, object(), "10.64.0.10", 80,
            attempts=5, pause=0, sleep=lambda _: None)
        self.assertEqual(bound, "10.64.0.10")
        self.assertEqual(len(made), 3)

    def test_bind_never_falls_back_to_wildcard(self):
        # Worker contract: listen at the service address and
        # nowhere else. A wildcard bind would expose /whois on
        # the worker's own interfaces, so exhausting the retries
        # must raise, never widen.
        tried = []

        class Picky:
            def __init__(self, addr, handler):
                tried.append(addr)
                raise OSError(99, "Cannot assign requested address")
        with self.assertRaises(OSError):
            mod.bind_host_server(
                Picky, object(), "10.64.0.10", 80,
                attempts=3, pause=0, sleep=lambda _: None)
        self.assertEqual(tried, [("10.64.0.10", 80)] * 3)

    def test_bind_permission_error_diagnosed_not_retried(self):
        calls = []

        class Denied:
            def __init__(self, addr, handler):
                calls.append(addr)
                raise PermissionError(13, "Permission denied")
        with self.assertRaises(PermissionError) as ctx:
            mod.bind_host_server(Denied, object(), "10.64.0.10", 80,
                                 attempts=5, pause=0,
                                 sleep=lambda _: None)
        self.assertIn("CAP_NET_BIND_SERVICE", str(ctx.exception))
        self.assertEqual(len(calls), 1)

    def test_probe_error_envelope_fails_closed(self):
        text = json.dumps({"self": "10.64.0.2",
                           "error": "URLError: Connection refused"})
        self.assertIsNone(mod.parse_probe_reply(
            text, expected_machine=MACHINE))
        script = mod.probe_script("10.64.0.10", 80, 10)
        self.assertIn("error", script)

    def test_failed_leg_captures_classified_diag_not_raw_log(self):
        # Tag :7: raw log tail in one long JSON line never gave
        # the operator the startup reason. Now: classified diag
        # + log reason codes only, no raw lines anywhere.
        client = FakeClient(echo_replies=[b"branchbox-pong:other"])
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertNotIn("machine_log_tail", result)
        self.assertEqual(result["machine_log_lines"], 2)
        self.assertIn("diag", result)
        self.assertIn("guest_reason", result)

    def test_dockerfile_pythonpath_and_pinned_deps(self):
        dockerfile = (pathlib.Path(__file__).parent.parent /
                      "examples" / "Dockerfile.guest-host-proof"
                      ).read_text()
        self.assertIn(
            "ENV PYTHONPATH=/opt/branchbox/src:"
            "/opt/branchbox/vendor", dockerfile)
        self.assertIn("grpcio==1.86.1", dockerfile)
        self.assertIn("protobuf==6.33.6", dockerfile)


class QueueCollectTimeoutTests(unittest.TestCase):
    def test_collect_times_out_instead_of_hanging(self):
        import sys
        sys.path.insert(0, str(pathlib.Path(__file__).parent.parent
                               / "src"))
        from virtax.errors import VirtaxError
        from virtax.streams import _QueueIterable
        with self.assertRaises(VirtaxError) as ctx:
            _QueueIterable().collect(timeout=0.05)
        self.assertEqual(ctx.exception.failure.code, "timed-out")


class ServiceLauncherTests(unittest.TestCase):
    """examples/branchbox-service.sh: neither the worker nor init
    chroots into the service image files, so the launcher must
    locate the files root itself and exec the image's python on
    the script under it. Simulated layout, fake python."""

    def _layout(self, tmp):
        import os
        import shutil
        root = pathlib.Path(tmp) / "files"
        (root / "opt/branchbox/examples").mkdir(parents=True)
        (root / "opt/branchbox/src/virtax").mkdir(parents=True)
        (root / "usr/local/bin").mkdir(parents=True)
        (root / "usr/local/lib/python3.12/site-packages").mkdir(
            parents=True)
        (root / "opt/branchbox/vendor/grpc").mkdir(parents=True)
        (root / "opt/branchbox/examples/"
         "guest_host_live_slot.py").write_text("# proof\n")
        (root / "opt/branchbox/src/virtax/"
         "descriptor.bin").write_bytes(b"\x00")
        fake = root / "usr/local/bin/python3"
        fake.write_text(
            "#!/bin/sh\n"
            "echo \"FAKE-PYTHON args=$*\"\n"
            "echo \"LD_LIBRARY_PATH=$LD_LIBRARY_PATH\"\n"
            "echo \"PYTHONPATH=$PYTHONPATH\"\n"
            "echo \"PYTHONHOME=$PYTHONHOME\"\n")
        fake.chmod(0o755)
        launcher = root / "branchbox-service"
        shutil.copy(pathlib.Path(__file__).parent.parent /
                    "examples" / "branchbox-service.sh", launcher)
        launcher.chmod(0o755)
        return root, launcher

    def _run(self, argv, cwd, env=None):
        import os
        import subprocess
        clean = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        clean.update(env or {})
        return subprocess.run(argv, cwd=cwd, env=clean,
                              capture_output=True, text=True,
                              timeout=30)

    def test_guest_shape_resolves_from_files_cwd(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root, launcher = self._layout(tmp)
            # Init: cwd is the service files dir, socket appended.
            run = self._run([str(launcher), "guest",
                             "/run/virtax/services/x.sock"],
                            cwd=root)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn(
                "opt/branchbox/examples/guest_host_live_slot.py "
                "guest /run/virtax/services/x.sock", run.stdout)
            self.assertIn("usr/local/lib", run.stdout)
            self.assertIn("site-packages", run.stdout)
            self.assertIn("opt/branchbox/vendor", run.stdout)

    def test_host_shape_resolves_from_own_dir_elsewhere(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root, launcher = self._layout(tmp)
            # Worker: cwd may not be the files dir; $0 locates it,
            # and --listen/--config/--worker pass through intact.
            run = self._run(
                [str(launcher), "host", "--listen=10.64.0.10",
                 "--config=/cfg.json", "--worker=/w.sock"],
                cwd=tmp)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn(
                f"{root}/opt/branchbox/examples/"
                "guest_host_live_slot.py host "
                "--listen=10.64.0.10 --config=/cfg.json "
                "--worker=/w.sock", run.stdout)
            self.assertIn(f"LD_LIBRARY_PATH={root}/usr/local/lib",
                          run.stdout)

    def test_image_loader_exec_with_library_path(self):
        # The program loads its libraries from the worker/machine,
        # not its image (docs "Build the image"): the launcher must
        # exec the image's own loader over the image's lib dirs,
        # with PYTHONHOME pinned (under an explicit loader
        # /proc/self/exe is the loader, not python).
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root, launcher = self._layout(tmp)
            ld_dir = root / "lib/x86_64-linux-gnu"
            ld_dir.mkdir(parents=True)
            loader = ld_dir / "ld-linux-x86-64.so.2"
            loader.write_text(
                "#!/bin/sh\n"
                "echo \"FAKE-LOADER args=$*\"\n"
                "echo \"PYTHONHOME=$PYTHONHOME\"\n")
            loader.chmod(0o755)
            run = self._run(
                [str(launcher), "host", "--listen=10.64.0.10",
                 "--config=/cfg.json", "--worker=/w.sock"],
                cwd=tmp)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("FAKE-LOADER args=--library-path "
                          f"{root}/usr/local/lib:"
                          f"{root}/usr/lib/x86_64-linux-gnu:",
                          run.stdout)
            self.assertIn(
                f"{root}/usr/local/bin/python3 "
                f"{root}/opt/branchbox/examples/"
                "guest_host_live_slot.py host "
                "--listen=10.64.0.10", run.stdout)
            self.assertIn(f"PYTHONHOME={root}/usr/local",
                          run.stdout)
            self.assertIn("branchbox-service: mode=host "
                          "inferred=0 argc=4 "
                          f"root={root} loader={loader}",
                          run.stderr)

    def test_missing_layout_fails_loud_not_silent(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            launcher = pathlib.Path(tmp) / "branchbox-service"
            import shutil
            shutil.copy(pathlib.Path(__file__).parent.parent /
                        "examples" / "branchbox-service.sh",
                        launcher)
            launcher.chmod(0o755)
            run = self._run([str(launcher), "guest", "/run/x.sock"],
                            cwd=tmp)
            self.assertEqual(run.returncode, 127)
            self.assertIn("cannot locate proof image files",
                          run.stderr)

    def test_mode_inference_never_exit_2_and_dockerfile(self):
        # Live 31 Dec: virtax init argv without guest|host first
        # hit usage exit Code(2), guest never served. Unknown or
        # missing mode must infer, never exit 2, args preserved.
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root, launcher = self._layout(tmp)
            # Unknown first arg, no host hints -> guest, preserved.
            run = self._run([str(launcher), "/run/x.sock"], cwd=root)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("guest /run/x.sock", run.stdout)
            self.assertIn("mode=guest inferred=1 argc=1",
                          run.stderr)
            # No args at all -> guest.
            run = self._run([str(launcher)], cwd=root)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("guest", run.stdout)
            self.assertIn("mode=guest inferred=1 argc=0",
                          run.stderr)
            # --listen hint -> host, args preserved.
            run = self._run([str(launcher),
                             "--listen=10.64.0.10"], cwd=root)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("host --listen=10.64.0.10", run.stdout)
            self.assertIn("mode=host inferred=1 argc=1",
                          run.stderr)
            # whois hint -> host.
            run = self._run([str(launcher), "branchbox-whois"],
                            cwd=root)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("mode=host inferred=1", run.stderr)
            # cwd under /host/ -> host even with neutral args.
            host_cwd = root / "host"
            host_cwd.mkdir()
            run = self._run([str(launcher), "/run/x.sock"],
                            cwd=host_cwd)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("mode=host inferred=1", run.stderr)
            # No dirname binary dependency (proof image Code(1)).
            text = launcher.read_text()
            self.assertNotIn("$(dirname", text)
            self.assertIn("${0%/*}", text)
        dockerfile = (pathlib.Path(__file__).parent.parent /
                      "examples" / "Dockerfile.guest-host-proof"
                      ).read_text()
        self.assertIn("COPY examples/branchbox-service.sh "
                      "/branchbox-service", dockerfile)
        self.assertIn("RUN chmod 755 /branchbox-service",
                      dockerfile)
        self.assertIn("branchbox-proof:8", dockerfile)

    def test_grpcio_vendored_not_site_packages_only(self):
        # Slot run reported grpcio missing although the image
        # pip-installed it into site-packages: deps must be
        # vendored under opt/branchbox/vendor, the launcher must
        # put vendor on PYTHONPATH, and the image build check
        # must import with -S (no site module) asserting the
        # vendor paths, so a non-vendored image cannot build.
        dockerfile = (pathlib.Path(__file__).parent.parent /
                      "examples" / "Dockerfile.guest-host-proof"
                      ).read_text()
        self.assertIn("--target /opt/branchbox/vendor", dockerfile)
        self.assertIn("python3 -S -c", dockerfile)
        self.assertIn("grpc.__file__.startswith("
                      "'/opt/branchbox/vendor/')", dockerfile)
        self.assertIn("branchbox-proof:8", dockerfile)
        launcher = (pathlib.Path(__file__).parent.parent /
                    "examples" / "branchbox-service.sh").read_text()
        self.assertIn('opt/branchbox/src:$prefix/opt/branchbox/vendor',
                      launcher)
        self.assertIn("pythonpath=$PYTHONPATH", launcher)


class PushProofImageTests(unittest.TestCase):
    """Registry tag manifest missing: the push must verify the
    registry serves the exact tag's manifest, fail-closed."""

    def _run_script(self, tmp, image, manifest_code="200", extra=(),
                    blob_code="200", crane=True, docker_fail="",
                    env_extra=None, manifest_body=None,
                    manifest_digest=None):
        import os
        import subprocess
        import tempfile  # noqa: F401  (tmp is a TemporaryDirectory)
        bindir = pathlib.Path(tmp) / "bin"
        bindir.mkdir(exist_ok=True)
        log = pathlib.Path(tmp) / "fake.log"
        docker = bindir / "docker"
        docker.write_text(
            "#!/bin/sh\n"
            'echo "docker $*" >>"$FAKE_LOG"\n'
            'if [ -n "$FAKE_DOCKER_FAIL" ]; then\n'
            '  case "$*" in *push=true*)\n'
            '    echo "$FAKE_DOCKER_FAIL" >&2; exit 1 ;;\n'
            "  esac\n"
            "fi\n"
            # buildx type=oci dest=<tar>: create a real empty
            # tar so the script can unpack the layout dir.
            'for arg in "$@"; do\n'
            '  case "$arg" in *type=oci,dest=*)\n'
            '    dest="${arg#*dest=}"; dest="${dest%%,*}"\n'
            '    tar -cf "$dest" -T /dev/null ;;\n'
            "  esac\n"
            "done\n"
            "exit 0\n")
        if crane:
            crane_bin = bindir / "crane"
            crane_bin.write_text(
                "#!/bin/sh\n"
                'echo "crane $*" >>"$FAKE_LOG"\n'
                "exit 0\n")
            crane_bin.chmod(0o755)
            (bindir / "crane.sha256").write_text(
                hashlib.sha256(
                    crane_bin.read_bytes()).hexdigest() + "\n")
        for tool in ("systemctl", "service"):
            fake = bindir / tool
            fake.write_text(
                "#!/bin/sh\n"
                f'echo "{tool} $*" >>"$FAKE_LOG"\n'
                "exit 0\n")
            fake.chmod(0o755)
        curl = bindir / "curl"
        curl.write_text(
            "#!/bin/sh\n"
            'echo "curl $*" >>"$FAKE_LOG"\n'
            "body= headers= url=\n"
            "while [ $# -gt 0 ]; do\n"
            '  case "$1" in\n'
            "    -o) body=$2; shift 2 ;;\n"
            "    -D) headers=$2; shift 2 ;;\n"
            "    -w|-H) shift 2 ;;\n"
            "    -K) cat >/dev/null; shift 2 ;;\n"
            '    *) url=$1; shift ;;\n'
            "  esac\n"
            "done\n"
            'case "$url" in\n'
            "  */tags/list)\n"
            "    printf '{\"tags\":[\"7\"]}' >\"$body\"\n"
            "    printf 'HTTP/1.1 200 OK\\r\\n\\r\\n' >\"$headers\"\n"
            "    printf '200' ;;\n"
            "  */blobs/sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)\n"
            "    code=\"${FAKE_BLOB_CODE:-200}\"\n"
            "    printf '{\"os\":\"linux\",\"architecture\":\"amd64\"}' >\"$body\"\n"
            "    printf 'HTTP/1.1 %s\\r\\n\\r\\n' \"$code\" >\"$headers\"\n"
            "    printf '%s' \"$code\" ;;\n"
            "  */blobs/*)\n"
            "    code=\"${FAKE_BLOB_CODE:-200}\"\n"
            "    printf 'x' >\"$body\"\n"
            "    printf 'HTTP/1.1 %s\\r\\n\\r\\n' \"$code\" >\"$headers\"\n"
            "    printf '%s' \"$code\" ;;\n"
            "  *)\n"
            '    code="${FAKE_MANIFEST_CODE:-200}"\n'
            '    case "$url" in */manifests/sha256:*) FAKE_MANIFEST_BODY= ;; esac; if [ -n "$FAKE_MANIFEST_BODY" ]; then printf \'%s\' "$FAKE_MANIFEST_BODY" >"$body"; else printf \'%s\' \'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":42},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","size":123}]}\' >"$body"; fi\n'
            "    if [ \"$code\" = 200 ]; then\n"
            '      printf "HTTP/1.1 200 OK\\r\\nDocker-Content-Digest: ${FAKE_MANIFEST_DIGEST:-sha256:2baa7be591cbb927c69a065c3bf691befdbf3867aa1194070ea096a50df65ea0}\\r\\n\\r\\n" >"$headers"\n'
            "    else\n"
            "      printf 'HTTP/1.1 %s\\r\\n\\r\\n' \"$code\" >\"$headers\"\n"
            "    fi\n"
            "    printf '%s' \"$code\" ;;\n"
            "esac\n")
        docker.chmod(0o755)
        curl.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = f"{bindir}:{env['PATH']}"
        env["FAKE_LOG"] = str(log)
        env["FAKE_MANIFEST_CODE"] = manifest_code
        env["FAKE_BLOB_CODE"] = blob_code
        env["FAKE_DOCKER_FAIL"] = docker_fail
        env["FAKE_MANIFEST_BODY"] = manifest_body or ""
        env["FAKE_MANIFEST_DIGEST"] = manifest_digest or ""
        env["PROOF_MANIFEST_ATTEMPTS"] = "1"
        env["PROOF_PUSH_LOG"] = str(pathlib.Path(tmp) / "push.log")
        # Never touch the real daemon.json from tests, and
        # make crane presence deterministic.
        env["PROOF_DOCKER_DAEMON_JSON"] = str(
            pathlib.Path(tmp) / "daemon.json")
        if crane:
            env["PROOF_CRANE"] = str(bindir / "crane")
        else:
            env["PROOF_CRANE"] = str(bindir / "no-crane-here")
        env.update(env_extra or {})
        root = pathlib.Path(__file__).parent.parent
        run = subprocess.run(
            ["sh", str(root / "examples" / "push_proof_image.sh"),
             *extra, image],
            capture_output=True, text=True, env=env, cwd=tmp,
            timeout=60)
        return run, log.read_text() if log.exists() else ""

    def test_manifest_verified_ok(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            run, log = self._run_script(
                tmp, "10.0.2.15:5000/branchbox-proof:7")
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("manifest=ok", run.stdout)
            self.assertIn("digest=sha256:2baa7be591cbb927c69a065c3bf691befdbf3867aa1194070ea096a50df65ea0", run.stdout)
            self.assertIn("blobs=2", run.stdout)
            self.assertIn("tags=ok", run.stdout)
            # One plain manifest: no attestation index.
            self.assertIn("--provenance=false", log)
            self.assertIn("--sbom=false", log)
            self.assertIn("oci-mediatypes=true", log)
            # HTTP registry: docker must not push (it speaks
            # HTTPS and dies); crane pushes the OCI layout
            # over plain HTTP instead.
            self.assertIn("type=oci,dest=", log)
            self.assertIn("crane push --insecure --platform linux/amd64", log)
            self.assertIn("10.0.2.15:5000/branchbox-proof:7", log)
            self.assertNotIn("push=true", log)
            self.assertNotIn("registry.insecure", log)
            self.assertIn("/v2/branchbox-proof/blobs/sha256:" + "b" * 64,
                          log)
            self.assertIn("/v2/branchbox-proof/blobs/sha256:" + "c" * 64,
                          log)
            self.assertIn(
                "http://10.0.2.15:5000/v2/branchbox-proof/manifests/7",
                log)
            self.assertIn("/v2/branchbox-proof/tags/list", log)

    def test_oci_index_manifest_resolved(self):
        # crane push of an OCI layout without --platform pushes
        # the index; verify must resolve the platform child.
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            run, log = self._run_script(
                tmp, "10.0.2.15:5000/branchbox-proof:7",
                manifest_body='{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:2baa7be591cbb927c69a065c3bf691befdbf3867aa1194070ea096a50df65ea0","size":400,"platform":{"os":"linux","architecture":"amd64"}}]}',
                manifest_digest='sha256:5532da503c9906b614e5e73a3ae488dbfc66b492d2ce587866e0004f615b2f0a')
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("manifest=ok", run.stdout)
            self.assertIn("blobs=2", run.stdout)
            self.assertIn("/manifests/sha256:2baa7be591cbb927c69a065c3bf691befdbf3867aa1194070ea096a50df65ea0", log)

    def test_docker_schema2_media_types_verified_ok(self):
        # buildx/crane can preserve Docker schema2 media
        # types end to end; rejecting the rootfs layer type
        # failed verification on a pullable image.
        import tempfile
        body = ('{"schemaVersion":2,"mediaType":'
                '"application/vnd.docker.distribution.'
                'manifest.v2+json","config":{"mediaType":'
                '"application/vnd.docker.container.image.'
                'v1+json","digest":"sha256:' + "b" * 64 +
                '","size":42},"layers":[{"mediaType":'
                '"application/vnd.docker.image.rootfs.diff.'
                'tar.gzip","digest":"sha256:' + "c" * 64 +
                '","size":123}]}')
        digest = "sha256:" + hashlib.sha256(
            body.encode()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = self._run_script(
                tmp, "10.0.2.15:5000/branchbox-proof:7",
                manifest_body=body, manifest_digest=digest)
            self.assertEqual(run.returncode, 0,
                             run.stdout + run.stderr)
            self.assertIn("manifest=ok", run.stdout)
            self.assertIn("blobs=2", run.stdout)

    def test_manifest_404_fails_closed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = self._run_script(
                tmp, "10.0.2.15:5000/branchbox-proof:7",
                manifest_code="404")
            self.assertEqual(run.returncode, 1)
            self.assertIn("manifest=missing stage=manifest reason=manifest-failed http=404",
                          run.stdout)

    def test_manifest_401_is_auth_not_missing(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = self._run_script(
                tmp, "10.0.2.15:5000/branchbox-proof:7",
                manifest_code="401")
            self.assertEqual(run.returncode, 1)
            self.assertIn("stage=manifest-auth reason=manifest-auth-failed http=401", run.stdout)

    def test_blob_404_fails_closed(self):
        # Tag :6 manifest=ok while worker never fetched a blob:
        # manifest presence must not pass without fetchable
        # config/layer blobs.
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = self._run_script(
                tmp, "10.0.2.15:5000/branchbox-proof:7",
                blob_code="404")
            self.assertEqual(run.returncode, 1)
            self.assertIn("manifest=missing stage=blob reason=blob-failed http=404",
                          run.stdout)

    def test_bad_references_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            for image in ("branchbox-proof:7",
                          "10.0.2.15:5000/branchbox-proof",
                          "10.0.2.15:5000/branchbox-proof:latest"):
                run, log = self._run_script(tmp, image)
                self.assertEqual(run.returncode, 2, image)
                self.assertNotIn("docker push", log)

    def test_loopback_registry_rejected(self):
        # Verified via an operator tunnel (localhost:5000) the
        # manifest was ok while the cluster-facing pull
        # (10.0.2.15:5000) got "no such image": loopback
        # references must never reach build/push/verify.
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            for image in ("localhost:5000/branchbox-proof:7",
                          "127.0.0.1:5000/branchbox-proof:7",
                          "[::1]:5000/branchbox-proof:7",
                          "0.0.0.0:5000/branchbox-proof:7"):
                run, log = self._run_script(tmp, image)
                self.assertEqual(run.returncode, 2, image)
                self.assertIn("loopback", run.stderr)
                self.assertNotIn("docker push", log)
                self.assertNotIn("curl", log)

    def test_verify_only_checks_cluster_reference(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            run, log = self._run_script(
                tmp, "10.0.2.15:5000/branchbox-proof:7",
                extra=("--verify-only",))
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("manifest=ok", run.stdout)
            self.assertIn("verify_only=1", run.stdout)
            self.assertNotIn("docker push", log)
            self.assertNotIn("docker build", log)
            self.assertIn(
                "http://10.0.2.15:5000/v2/branchbox-proof/manifests/7",
                log)
            run, _ = self._run_script(
                tmp, "10.0.2.15:5000/branchbox-proof:7",
                manifest_code="404", extra=("--verify-only",))
            self.assertEqual(run.returncode, 1)
            self.assertIn("manifest=missing stage=manifest reason=manifest-failed http=404",
                          run.stdout)

    def test_https_registry_pushes_via_buildx_no_insecure(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            run, log = self._run_script(
                tmp, "registry.example.com/branchbox-proof:7")
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("push=true", log)
            self.assertNotIn("crane push", log)
            self.assertNotIn("registry.insecure", log)
            self.assertIn(
                "https://registry.example.com/v2/branchbox-proof"
                "/manifests/7", log)

    def test_http_without_crane_merges_daemon_insecure(self):
        # No crane: fallback merges the exact registry into
        # daemon.json insecure-registries (other keys kept,
        # backup written) and restarts docker before push.
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            daemon = pathlib.Path(tmp) / "daemon.json"
            daemon.write_text(json.dumps(
                {"log-driver": "json-file",
                 "insecure-registries": ["other.example:5000"]}))
            run, log = self._run_script(
                tmp, "10.0.2.15:5000/branchbox-proof:7",
                crane=False)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            cfg = json.loads(daemon.read_text())
            self.assertEqual(cfg["log-driver"], "json-file")
            self.assertEqual(
                cfg["insecure-registries"],
                ["other.example:5000", "10.0.2.15:5000"])
            self.assertTrue(
                (pathlib.Path(tmp) / "daemon.json.branchbox.bak")
                .exists())
            self.assertIn("systemctl restart docker", log)
            self.assertIn("push=true", log)
            self.assertIn("registry.insecure=true", log)
            self.assertNotIn("crane push", log)

    def test_https_to_http_failure_classified(self):
        # The exact live failure must name itself in the
        # short line, not hide behind stage=build-push.
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = self._run_script(
                tmp, "10.0.2.15:5000/branchbox-proof:7",
                crane=False,
                docker_fail="http: server gave HTTP response "
                            "to HTTPS client")
            self.assertEqual(run.returncode, 1)
            self.assertIn("reason=https-to-http-registry",
                          run.stdout)

    def test_tag_eight_consistent_everywhere(self):
        root = pathlib.Path(__file__).parent.parent
        dockerfile = (root / "examples" /
                      "Dockerfile.guest-host-proof").read_text()
        docs = (root / "docs" / "GUEST_HOST_PROOF.md").read_text()
        self.assertIn("push_proof_image.sh <registry>/branchbox-proof:8",
                      dockerfile)
        self.assertIn("push_proof_image.sh <registry>/branchbox-proof:8",
                      docs)
        # cluster.toml carries the digest-pinned reference,
        # never the mutable tag that was pushed/verified.
        self.assertIn(
            'image = "<registry>/branchbox-proof@sha256:<digest>"',
            docs)
        self.assertNotIn('image = "<registry>/branchbox-proof:8"', docs)
        self.assertNotIn('image = "<registry>/branchbox-proof:7"', docs)
        self.assertIn("--verify-only", docs)


class TagSevenDiagTests(unittest.TestCase):
    """Tag :7 blobs=11 verified, both legs refused, exact startup
    reason unreachable (raw guest log tail + worker-side host
    log). Tag :8 captures it in-band, classified, short."""

    def test_classify_exact_reasons(self):
        cases = [
            (ModuleNotFoundError("No module named 'grpc'"),
             "module-not-found:grpc"),
            (OSError(13, "Permission denied"), "permission-denied"),
            (OSError(99, "Cannot assign requested address"),
             "address-not-available"),
            (OSError(98, "Address already in use"),
             "address-in-use"),
            (OSError(111, "Connection refused"),
             "connection-refused"),
            ("error while loading shared libraries: "
             "libssl.so.3: cannot open shared object file",
             "shared-library:libssl.so.3"),
            ("cannot locate proof image files (cwd=/x)",
             "layout-not-found"),
            ("exec format error", "exec-format"),
            (FileNotFoundError(
                2, "No such file or directory: "
                "'/opt/branchbox/examples/guest_host_live_slot.py'"),
             "no-such-file:guest_host_live_slot.py"),
            ("not-a-host-service: started by worker",
             "not-a-host-service"),
        ]
        for error, expected in cases:
            self.assertEqual(mod.classify_startup_error(error),
                             expected, repr(error))
        self.assertEqual(
            mod.startup_reason("bind", OSError(13, "denied")),
            "bind:permission-denied")

    def test_sanitizer_never_carries_secrets(self):
        text = ("token=supersecretvalue123 api_key: abcdef123456 "
                "Authorization Bearer xyz987longtokenvalue "
                + "a" * 64)
        clean = mod.sanitize_message(text)
        for secret in ("supersecretvalue123", "abcdef123456",
                       "xyz987longtokenvalue", "a" * 64):
            self.assertNotIn(secret, clean)
        token = mod.sanitize_token("Bind: Permission Denied!! "
                                   "token=supersecretvalue123")
        self.assertNotIn("supersecret", token)
        self.assertRegex(token, r"^[a-z0-9:._-]+$")

    def test_short_result_no_ids_no_json_no_secrets(self):
        result = {"passed": False,
                  "failed_legs": ["guest_echo", "host_probe"],
                  "guest_stage": "failed",
                  "guest_reason": "launcher:module-not-found:grpc",
                  "host_stage": "failed",
                  "host_reason": "bind:permission-denied",
                  "guest_attempts": 18, "host_attempts": 56,
                  "cleanup": True,
                  "ids": {"machine": "mch_secretid"}}
        line = mod.short_result(result)
        self.assertIn("guest_reason=launcher:module-not-found:grpc",
                      line)
        self.assertIn("host_reason=bind:permission-denied", line)
        self.assertNotIn("mch_secretid", line)
        self.assertNotIn("{", line)
        self.assertLessEqual(len(line), 260)

    def test_diag_write_parse_roundtrip_drops_extra_fields(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = str(pathlib.Path(tmp) / "diag.json")
            self.assertEqual(mod.write_diag(
                "guest", "failed", "bind:cannot-bind", 1,
                paths=[path]), 1)
            parsed = mod.parse_diag_payload(
                pathlib.Path(path).read_text())
            self.assertEqual(parsed, {
                "mode": "guest", "stage": "failed",
                "reason": "bind:cannot-bind", "exit": 1})
        hostile = json.dumps({
            "mode": "guest", "stage": "failed",
            "reason": "x token=supersecretvalue123",
            "exit": 1, "config": {"api_key": "supersecretvalue123"}})
        parsed = mod.parse_diag_payload(hostile)
        self.assertNotIn("supersecret", json.dumps(parsed))
        self.assertNotIn("config", parsed)
        self.assertIsNone(mod.parse_diag_payload("not json"))
        self.assertIsNone(mod.parse_diag_payload(
            json.dumps({"mode": "evil", "stage": "failed"})))

    def test_diag_script_compiles_and_reply_sanitizes(self):
        script = mod.diag_script("10.64.0.10", 80)
        compile(script, "<diag>", "exec")
        self.assertIn("branchbox-guest-diag", script)
        self.assertIn("/diag", script)
        reply = json.dumps({
            "guest": {"mode": "guest", "stage": "failed",
                      "reason": "launcher:module-not-found:grpc",
                      "exit": 1, "raw": "token=supersecretvalue"},
            "host": {"mode": "host", "stage": "failed",
                     "reason": "bind:permission-denied",
                     "bound_port": 8080},
            "layout": {"guest_dir": True, "guest_socket": False,
                       "evil": True},
            "host_error": "ConnectionRefusedError"})
        parsed = mod.parse_diag_reply(reply)
        self.assertEqual(parsed["guest"]["reason"],
                         "launcher:module-not-found:grpc")
        self.assertEqual(parsed["host"]["bound_port"], 8080)
        self.assertEqual(parsed["layout"],
                         {"guest_dir": True, "guest_socket": False})
        self.assertNotIn("supersecret", json.dumps(parsed))
        with self.assertRaises(ValueError):
            mod.diag_script("whois.internal", 80)

    def test_client_failure_captures_exact_diag_reasons(self):
        diag = json.dumps({
            "guest": {"mode": "guest", "stage": "failed",
                      "reason": "launcher:module-not-found:grpc",
                      "exit": 1},
            "host": {"mode": "host", "stage": "failed",
                     "reason": "bind:permission-denied",
                     "bound_port": 8080},
            "layout": {"guest_dir": True, "guest_socket": False,
                       "guest_proc": False}})
        client = FakeClient(
            echo_replies=[RuntimeError("connection refused")],
            exec_text=json.dumps(
                {"self": "10.64.0.2",
                 "error": "URLError: Connection refused"}),
            diag_text=diag)
        code, result = run_verifier(client)
        self.assertEqual(code, 1)
        self.assertEqual(result["guest_reason"],
                         "launcher:module-not-found:grpc")
        self.assertEqual(result["host_reason"],
                         "bind:permission-denied")
        self.assertEqual(result["guest_stage"], "failed")
        self.assertIn("guest_reason=launcher:module-not-found:grpc",
                      LAST_SHORT)
        self.assertIn("host_reason=bind:permission-denied",
                      LAST_SHORT)
        self.assertNotIn(MACHINE, LAST_SHORT)
        self.assertNotIn("machine_log_tail", result)

    def test_quiet_prints_only_short_line(self):
        clock = FakeClock()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = mod.run_client(
                FakeClient(),
                env={"BRANCHBOX_PROOF_READY_TIMEOUT": "5",
                     "BRANCHBOX_PROOF_QUIET": "1"},
                now=clock.now, sleep=clock.sleep)
        lines = [line for line in out.getvalue().splitlines() if line]
        self.assertEqual(code, 0)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith(
            "BRANCHBOX-PROOF-RESULT passed=true"))

    def test_host_handler_diag_and_whois_fail_closed(self):
        import threading
        import urllib.error
        import urllib.request
        state = {"stage": "failed",
                 "reason": "import-runtime:no-grpcio",
                 "runtime": None, "bound_port": 8080}
        server = mod._host_server_cls()(
            ("127.0.0.1", 0), mod._host_handler(state))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            body = json.loads(urllib.request.urlopen(
                f"http://127.0.0.1:{port}/diag",
                timeout=5).read())
            self.assertEqual(body["reason"],
                             "import-runtime:no-grpcio")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/whois?address=10.0.0.2",
                    timeout=5)
            self.assertEqual(ctx.exception.code, 503)
            payload = json.loads(ctx.exception.read())
            self.assertIs(payload["found"], False)
        finally:
            server.shutdown()
            server.server_close()

    def test_diag_host_serves_reason_then_exits_child_code(self):
        import socket
        import threading
        import urllib.request
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        outcome = {}

        def serve():
            outcome["code"] = mod.run_diag_host([
                f"--listen=127.0.0.1:{port}",
                "--reason=launcher:exit-3", "--exit=3",
                "--ttl=2"])
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        body = None
        for _ in range(50):
            try:
                body = json.loads(urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/diag",
                    timeout=2).read())
                break
            except Exception:
                thread.join(timeout=0.1)
        self.assertIsNotNone(body)
        self.assertEqual(body["reason"], "launcher:exit-3")
        thread.join(timeout=5)
        self.assertEqual(outcome.get("code"), 3)

    def test_launcher_child_failure_classifies_and_writes_diag(self):
        import tempfile
        layout = ServiceLauncherTests()
        with tempfile.TemporaryDirectory() as tmp:
            root, launcher = layout._layout(tmp)
            fake = root / "usr/local/bin/python3"
            fake.write_text(
                "#!/bin/sh\n"
                "echo \"ModuleNotFoundError: No module named "
                "'grpc' token=supersecretvalue123\" >&2\n"
                "exit 3\n")
            fake.chmod(0o755)
            run = layout._run(
                [str(launcher), "guest", "/run/x.sock"], cwd=root)
            self.assertEqual(run.returncode, 3, run.stderr)
            self.assertIn(
                "BRANCHBOX-SERVICE-RESULT mode=guest stage=failed "
                "reason=launcher:module-not-found:grpc exit=3",
                run.stderr)
            diag = mod.parse_diag_payload(
                pathlib.Path(
                    "/tmp/branchbox-guest-diag.json").read_text())
            self.assertEqual(diag["reason"],
                             "launcher:module-not-found:grpc")
            self.assertNotIn(
                "supersecret",
                pathlib.Path(
                    "/tmp/branchbox-guest-diag.json").read_text())
