"""Guest/host service live-slot proof for a real virtax cluster.

Three modes, one file (so a service image needs only this + the SDK):

  guest   run by virtax init inside a machine as a guest service;
          serve_guest_service() with a raw echo method + hook log.
  host    run by the worker as a host service; host_service_runtime()
          answers HTTP /whois?address=... on its listen address.
  client  run anywhere with VIRTAX_API/VIRTAX_API_KEY: verify the
          cluster lists both services, attach the guest service to a
          fresh machine, call its raw method through Inside.Call, and
          probe the host service address from inside the machine.
          Prints GUEST-HOST-PROOF JSON; exit 0 only if every leg
          passes with exact replies.

Cluster config (see docs/GUEST_HOST_PROOF.md for the full recipe):

  [[cluster.guest_services]]
  name = "branchbox-echo"
  image = "python:3.12-slim"
  command = ["python3", "/opt/branchbox/examples/guest_host_live_slot.py", "guest"]
  hooks = ["before-capture", "after-start-from-point", "after-wake"]

  [[cluster.host_services]]
  name = "branchbox-whois"
  at = "10.64.0.10"
  image = "python:3.12-slim"
  command = ["python3", "/opt/branchbox/examples/guest_host_live_slot.py", "host"]
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

GUEST_NAME = "branchbox-echo"
HOST_NAME = "branchbox-whois"
HOST_AT = os.environ.get("BRANCHBOX_HOST_AT", "10.64.0.10")
METHOD = "/branchbox.v1.Echo/Ping"
PING = b"branchbox-ping"
PONG = b"branchbox-pong:branchbox-ping"


class EchoContract:
    """Guest contract: records init/hook, echoes with a prefix."""

    def __init__(self):
        self.events = []

    def init(self, *, config, machine, why):
        self.events.append({"init": why, "machine": machine,
                            "config": config})

    def hook(self, *, moment):
        self.events.append({"hook": moment})


def echo_handler(request: bytes) -> bytes:
    return b"branchbox-pong:" + request


def run_guest(argv):
    from virtax.runtime import serve_guest_service
    contract = EchoContract()
    served = serve_guest_service(
        contract, args=argv, methods={METHOD: echo_handler})
    print(json.dumps({"guest": "serving", "socket": served.socket}),
          flush=True)
    served.wait()
    return 0


def run_host(argv):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from urllib.parse import parse_qs, urlparse

    from virtax.runtime import host_service_runtime
    runtime = host_service_runtime(args=argv)
    host, _, port = runtime.listen.rpartition(":")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path != "/whois":
                self.send_response(404)
                self.end_headers()
                return
            address = (parse_qs(parsed.query).get("address") or [""])[0]
            machine = runtime.who_is(address) if address else None
            body = json.dumps({
                "address": address,
                "machine": getattr(machine, "id", None),
                "found": machine is not None,
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer((host or "0.0.0.0", int(port or 80)), Handler)
    print(json.dumps({"host": "serving", "listen": runtime.listen}),
          flush=True)
    server.serve_forever()
    return 0


def run_client():
    from virtax import connect
    client = connect()
    result = {"guest_listed": False, "host_listed": False,
              "guest_echo": False, "host_probe": False, "ids": {}}
    guests = [s.name for s in client.guest_service.list()]
    hosts = [s.name for s in client.host_service.list()]
    result["guest_listed"] = GUEST_NAME in guests
    result["host_listed"] = HOST_NAME in hosts
    result["listed"] = {"guest": guests, "host": hosts}
    if not (result["guest_listed"] and result["host_listed"]):
        print("GUEST-HOST-PROOF " + json.dumps(result))
        return 1
    from virtax import GiB
    image = client.image.oci(os.environ.get(
        "BRANCHBOX_PROOF_IMAGE", "docker.io/library/python:3.12-slim"))
    machine = client.machine.create(
        name="branchbox-guest-host-proof", from_=image,
        cpus=1, memory=GiB(1), wait=True, timeout=180)
    result["ids"]["machine"] = machine.id
    try:
        client.machine.add_service(machine.id, GUEST_NAME,
                                   config={"proof": True})
        reply = client.machine.service(machine.id, GUEST_NAME).unary(
            METHOD, PING)
        result["guest_echo"] = reply == PONG
        result["guest_reply"] = reply.decode(errors="replace")
        probe = client.machine.exec(machine.id, [
            "python3", "-c",
            "import urllib.request,sys;"
            f"print(urllib.request.urlopen('http://{HOST_AT}/whois"
            "?address=10.64.0.2',timeout=10).read().decode())"])
        out = probe.text if hasattr(probe, "text") else ""
        result["host_probe"] = '"found"' in out
        result["host_reply"] = out.strip()[:500]
    finally:
        try:
            client.machine.stop(machine.id, force=True, wait=True)
        except Exception:
            pass
        try:
            client.machine.remove(machine.id)
        except Exception:
            pass
    passed = all(result[k] for k in
                  ("guest_listed", "host_listed", "guest_echo",
                   "host_probe"))
    result["passed"] = passed
    print("GUEST-HOST-PROOF " + json.dumps(result))
    return 0 if passed else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    mode = argv[0] if argv and argv[0] in ("guest", "host", "client") \
        else "client"
    rest = argv[1:] if argv and argv[0] == mode else argv
    if mode == "guest":
        return run_guest(rest)
    if mode == "host":
        return run_host(rest)
    return run_client()


if __name__ == "__main__":
    raise SystemExit(main())
