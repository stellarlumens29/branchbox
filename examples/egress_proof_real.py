"""Positive egress-control proof on a REAL virtax cluster with outside NAT.

Forks three branches from one point -- egress off / allowlist / open --
and runs the same real socket probes inside each:

  https-allowed   TCP+TLS to the allowed host (default example.com:443)
  https-other     TCP to a non-allowlisted public IP:443
  dns-udp-public  DNS query over UDP to a public resolver (1.1.1.1:53)

Expected differential (the proof):
  open       all three succeed      (outside is genuinely reachable)
  off        all three fail         (policy blocks, target exists)
  allowlist  only https-allowed     (exactly the allowed /32 tcp 443)

This is the measurement the free single-node CI cluster could not make
(no outside NAT: even egress=open reached nothing, so blocked probes
could not distinguish policy from no-route). Run it on a cluster whose
branches have real internet egress, e.g. virtax on a boxd machine:

    VIRTAX_API=<host> VIRTAX_API_KEY=<key> \
        PYTHONPATH=src python3 examples/egress_proof_real.py

Options: --allowed-host, --other-ip, --dns-ip, --timeout (per-probe
seconds), --image. Prints one EGRESS-PROOF JSON line; exit 0 only if
the full differential holds. All branches/sandbox are cleaned up.
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

CHANNELS = ("https-allowed", "https-other", "dns-udp-public")
PRESETS = ("off", "allowlist", "open")


def expected_matrix() -> dict[str, dict[str, bool]]:
    """preset -> channel -> should-succeed. Pure; unit-tested."""
    return {
        "off": {c: False for c in CHANNELS},
        "allowlist": {"https-allowed": True, "https-other": False,
                      "dns-udp-public": False},
        "open": {c: True for c in CHANNELS},
    }


def evaluate(results: dict[str, dict[str, bool]]) -> dict:
    """Compare observed preset->channel->succeeded against expected.

    Returns {"passed": bool, "mismatches": [...], "positive_control":
    bool}. positive_control is True only if the open branch reached
    everything -- without it, blocked probes prove nothing.
    """
    expected = expected_matrix()
    mismatches = []
    for preset in PRESETS:
        for channel in CHANNELS:
            got = results.get(preset, {}).get(channel)
            want = expected[preset][channel]
            if got is not want:
                mismatches.append({"preset": preset, "channel": channel,
                                   "expected": want, "got": got})
    return {
        "passed": not mismatches,
        "mismatches": mismatches,
        "positive_control": all(
            results.get("open", {}).get(c) is True for c in CHANNELS),
    }


def _probe_script(allowed_host: str, allowed_ip: str, other_ip: str,
                  dns_ip: str, timeout: float) -> str:
    """Probe code executed inside each branch; prints one JSON object."""
    return f"""
import json, socket, ssl
out = {{}}
def https(name, host, ip):
    s = socket.socket(); s.settimeout({timeout!r})
    try:
        s.connect((ip, 443))
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(s, server_hostname=host) as tls:
            tls.sendall(("GET / HTTP/1.0\\r\\nHost: " + host +
                         "\\r\\n\\r\\n").encode())
            data = tls.recv(128)
        out[name] = data.startswith(b"HTTP/")
    except Exception as e:
        out[name] = False
        out[name + "-error"] = type(e).__name__
    finally:
        try: s.close()
        except Exception: pass
https("https-allowed", {allowed_host!r}, {allowed_ip!r})
https("https-other", {other_ip!r}, {other_ip!r})
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout({timeout!r})
q = bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001")
try:
    s.sendto(q, ({dns_ip!r}, 53))
    data, _ = s.recvfrom(512)
    out["dns-udp-public"] = len(data) > 12
except Exception as e:
    out["dns-udp-public"] = False
    out["dns-udp-public-error"] = type(e).__name__
finally:
    s.close()
print(json.dumps(out))
"""


def _resolve(host: str) -> str:
    infos = socket.getaddrinfo(host, 443, socket.AF_INET,
                               socket.SOCK_STREAM)
    if not infos:
        raise RuntimeError(f"cannot resolve allowed host {host!r}")
    return infos[0][4][0]


def run_proof(box=None, *, allowed_host="example.com",
              other_ip="1.1.1.1", dns_ip="1.1.1.1", timeout=5.0,
              image="docker.io/library/python:3.12-slim") -> dict:
    from branchbox import Branchbox
    from virtax import connect

    own = box is None
    if own:
        box = Branchbox(connect(), default_ttl=900)
    allowed_ip = _resolve(allowed_host)
    script = _probe_script(allowed_host, allowed_ip, other_ip, dns_ip,
                           timeout)
    sandbox = None
    branches = []
    results: dict[str, dict[str, bool]] = {}
    probes: dict[str, dict] = {}
    ids: dict[str, str] = {}
    try:
        sandbox = box.sandbox(
            image, name="egress-proof-sandbox", command=["python3"],
            args=["-c", "import time; time.sleep(86400)"],
            egress="off", cpus=1, memory=1024**3)
        ids["sandbox"] = sandbox.id
        point = box.checkpoint(sandbox, name="egress-proof-point")
        ids["point"] = point.id
        branches = box.fork(
            point, 3, prefix="egress-proof",
            egresses=list(PRESETS),
            allow=[(f"{allowed_ip}/32", [443])])
        for preset, branch in zip(PRESETS, branches):
            ids[preset] = branch.machine.id
            started = time.monotonic()
            result = box.run(branch, ["python3", "-c", script],
                             timeout=int(timeout * 4 + 30))
            probe = None
            for line in result.text.splitlines():
                line = line.strip()
                if line.startswith("{"):
                    probe = json.loads(line)
            if probe is None:
                raise RuntimeError(
                    f"{preset} probe produced no JSON: "
                    f"code={result.code} out={result.text!r} "
                    f"err={result.errors!r}")
            probes[preset] = probe
            results[preset] = {c: probe.get(c) is True
                               for c in CHANNELS}
            print(f"egress={preset} {results[preset]} "
                  f"({time.monotonic() - started:.1f}s)", flush=True)
    finally:
        for branch in branches:
            try:
                box.discard(branch)
            except Exception:
                pass
        if sandbox is not None:
            try:
                box.client.machine.stop(sandbox, force=True, wait=True)
            except Exception:
                pass
            try:
                box.client.machine.remove(sandbox, disks="boot")
            except Exception:
                pass
        if own:
            box.client.close()
    verdict = evaluate(results)
    summary = {
        "allowed_host": allowed_host, "allowed_ip": allowed_ip,
        "other_ip": other_ip, "dns_ip": dns_ip,
        "ids": ids, "probes": probes, "results": results,
        "expected": expected_matrix(), **verdict,
    }
    print("EGRESS-PROOF " + json.dumps(summary), flush=True)
    print("EGRESS PROOF PASSED" if verdict["passed"]
          else "EGRESS PROOF FAILED", flush=True)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allowed-host", default="example.com")
    parser.add_argument("--other-ip", default="1.1.1.1")
    parser.add_argument("--dns-ip", default="1.1.1.1")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="per-probe timeout seconds")
    parser.add_argument("--image",
                        default="docker.io/library/python:3.12-slim")
    args = parser.parse_args()
    print("REAL CLUSTER MODE: egress proof on VIRTAX_API", flush=True)
    summary = run_proof(allowed_host=args.allowed_host,
                        other_ip=args.other_ip, dns_ip=args.dns_ip,
                        timeout=args.timeout, image=args.image)
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
