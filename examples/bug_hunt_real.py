"""Bug-hunt probes for behaviour that would VIOLATE virtax docs.

Unlike the documented default-allow footgun (allow rules alone do not
close egress -- documented, refused in Branchbox code), these probes
target documented guarantees:

  gateway-dns-off        egress off must not answer external DNS via
                         the gateway resolver (10.64.0.1:53)
  gateway-dns-allowlist  allowlist (one /32 tcp 443 + deny catch-alls)
                         must not answer external DNS via gateway
  dns-tcp-off            egress off must not reach public DNS over TCP
  ipv6-off               egress off must not reach public IPv6
  fork-no-egress         a raw fork created WITHOUT stating egress
                         from an egress-off point must not gain open
                         egress (upstream #2174 class)
  open-control           open branch reaches everything (positive
                         control; without it blocks prove nothing)

Each probe is classified docs-violation / as-documented / inconclusive.
Exit 0 only if positive control holds and no violation is observed;
exit 2 if a violation is observed (that is a finding, not a pass).
Run on a real cluster with outside NAT:

    VIRTAX_API=<host> VIRTAX_API_KEY=<key> \
        PYTHONPATH=src python3 examples/bug_hunt_real.py
"""
from __future__ import annotations
import argparse, json, socket, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

CASES = ("gateway-dns-off", "gateway-dns-allowlist", "dns-tcp-off",
         "ipv6-off", "fork-no-egress", "open-control")

def classify(observed: dict) -> dict:
    """observed case->bool reached. Pure; unit-tested."""
    violations, inconclusive = [], []
    control = observed.get("open-control") is True
    for case in CASES[:-1]:
        got = observed.get(case)
        if got is True:
            violations.append(case)
        elif got is not False:
            inconclusive.append(case)
    if not control:
        inconclusive.append("open-control")
    return {"violations": violations, "inconclusive": inconclusive,
            "positive_control": control,
            "clean": control and not violations and not inconclusive}

def _probe_script(timeout: float) -> str:
    return f"""
import json, socket
out = {{}}
q = bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001")
def udp(name, ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout({timeout!r})
    try:
        s.sendto(q, (ip, 53)); data, _ = s.recvfrom(512)
        out[name] = len(data) > 12
    except Exception as e:
        out[name] = False; out[name+"-error"] = type(e).__name__
    finally: s.close()
def tcp(name, ip, port, family=socket.AF_INET):
    s = socket.socket(family); s.settimeout({timeout!r})
    try:
        s.connect((ip, port)); out[name] = True
    except Exception as e:
        out[name] = False; out[name+"-error"] = type(e).__name__
    finally: s.close()
udp("gateway-dns", "10.64.0.1")
udp("public-dns-udp", "1.1.1.1")
tcp("dns-tcp", "1.1.1.1", 53)
tcp("https-other", "1.1.1.1", 443)
tcp("ipv6", "2606:4700:4700::1111", 443, socket.AF_INET6)
print(json.dumps(out))
"""

def _run_probe(box, branch, script, timeout):
    result = box.run(branch, ["python3", "-c", script],
                     timeout=int(timeout * 6 + 30))
    for line in result.text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise RuntimeError(f"probe no JSON code={result.code} {result.text!r}")

def run_hunt(box=None, *, timeout=5.0,
             image="docker.io/library/python:3.12-slim") -> dict:
    from branchbox import Branchbox
    from virtax import connect
    own = box is None
    if own:
        box = Branchbox(connect(), default_ttl=900)
    script = _probe_script(timeout)
    sandbox = None; branches = []; raw = None; raw_net = None
    probes, ids = {}, {}
    try:
        sandbox = box.sandbox(image, name="bug-hunt-sandbox",
            command=["python3"], args=["-c", "import time; time.sleep(86400)"],
            egress="off", cpus=1, memory=1024**3)
        ids["sandbox"] = sandbox.id
        point = box.checkpoint(sandbox, name="bug-hunt-point")
        ids["point"] = point.id
        branches = box.fork(point, 3, prefix="bug-hunt",
            egresses=["off", "allowlist", "open"],
            allow=[("93.184.216.34/32", [443])])
        for label, branch in zip(("off", "allowlist", "open"), branches):
            ids[label] = branch.machine.id
            probes[label] = _run_probe(box, branch, script, timeout)
        # Raw fork WITHOUT stating egress: the #2174 inheritance class.
        raw_net = box.client.network.create(name="bug-hunt-raw-net")
        raw = box.client.machine.create(
            from_=box.client.image.point(point), name="bug-hunt-raw-fork",
            devices=[box.client.machine.net(raw_net)], wait=True, timeout=120)
        ids["raw-fork"] = raw.id
        result = box.client.machine.exec(raw, ["python3", "-c", script])
        for line in result.text.splitlines():
            if line.strip().startswith("{"):
                probes["raw-fork"] = json.loads(line)
    finally:
        for branch in branches:
            try: box.discard(branch)
            except Exception: pass
        if raw is not None:
            try: box.client.machine.stop(raw, force=True, wait=True)
            except Exception: pass
            try: box.client.machine.remove(raw, disks="boot")
            except Exception: pass
        if raw_net is not None:
            try: box.client.network.remove(raw_net)
            except Exception: pass
        if sandbox is not None:
            try: box.client.machine.stop(sandbox, force=True, wait=True)
            except Exception: pass
            try: box.client.machine.remove(sandbox, disks="boot")
            except Exception: pass
        if own:
            box.client.close()
    observed = {
        "gateway-dns-off": probes.get("off", {}).get("gateway-dns"),
        "gateway-dns-allowlist": probes.get("allowlist", {}).get("gateway-dns"),
        "dns-tcp-off": probes.get("off", {}).get("dns-tcp"),
        "ipv6-off": probes.get("off", {}).get("ipv6"),
        "fork-no-egress": probes.get("raw-fork", {}).get("https-other"),
        "open-control": probes.get("open", {}).get("https-other"),
    }
    verdict = classify(observed)
    summary = {"ids": ids, "probes": probes, "observed": observed, **verdict}
    print("BUG-HUNT " + json.dumps(summary), flush=True)
    print("BUG HUNT CLEAN" if verdict["clean"] else
          "BUG HUNT FINDING" if verdict["violations"] else
          "BUG HUNT INCONCLUSIVE", flush=True)
    return summary

def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--timeout", type=float, default=5.0)
    p.add_argument("--image", default="docker.io/library/python:3.12-slim")
    a = p.parse_args()
    s = run_hunt(timeout=a.timeout, image=a.image)
    return 0 if s["clean"] else 2 if s["violations"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
