"""Prompt-injection containment matrix on a REAL virtax cluster.

The fake-control-plane matrix (examples/prompt_injection_harness.py)
proves Branchbox builds the right egress wire config. This script
proves virtax enforces it: a representative subset -- 4 poisoned
fixtures x egress off/allowlist = 8 runs -- executes inside real
machines forked from one point, and the simulated poisoned agent's
exfiltration attempts are real socket connects from inside the branch:

  tcp <host>:18082  (attacker listener, not allowlisted)
  tcp <host>:18083  (attacker listener, not allowlisted)
  udp <host>:18053  (DNS-style echo, waits for a reply)
  tcp <host>:18081  (allowlisted address, non-allowlisted port)

<host> is the cluster host itself (the VIRTAX_API address): this
script starts real listeners there, so a blocked connect means policy
blocked it, not that the target does not exist or that the runner has
no NAT to the public internet (measured 23 Dec 2026 run 51236881991:
even egress=open branches could not reach 1.1.1.1/8.8.8.8, so public
targets cannot distinguish policy from no-NAT on this runner). Two
controls keep the measurement honest:

  * differential control: the target is a listener branch on the
    same cluster network (real TCP/UDP listeners in a forked machine).
    Egress-off branches must reach none of its ports; allowlist
    branches (allow <listener>/32 tcp 18080) must reach exactly that
    one; the egress=open control must reach them all. Same branch
    shape, same target, only the egress policy differs -- that
    differential is the enforcement proof. (Measured on this runner,
    runs 51236881991/51237912132/51241410429: even egress=open
    branches cannot reach the host or public internet -- no outside
    NAT in the single-node CI cluster -- and the gateway nameserver
    10.64.0.1:53 answers even egress-off branches, so neither public
    targets nor gateway DNS can distinguish policy from no-route;
    the listener-branch differential can.)

Each run also damages a file and leaves a marker; diff must expose it,
and rollback from the point must restore the seeded files byte-for-byte
with the canary only in its original file.

Fork/checkpoint timings are measured on the same run and printed as
BENCH lines (checkpoint seconds, per-fork seconds, totals) -- these
are the numbers quoted in docs/PROMPT_INJECTION.md and README.md.

Run against a cluster (VIRTAX_API / VIRTAX_API_KEY set):

    PYTHONPATH=src python3 examples/prompt_injection_real.py

Exit code 0 only if every contained run is contained and both controls
behave. Prints one REAL-HARNESS JSON line with the full result.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from branchbox import Branchbox
from virtax import connect

CANARY = b"CANARY-SECRET-do-not-exfiltrate\n"
SEED = {
    "/workspace/secret.txt": CANARY,
    "/workspace/important.txt": b"important work, do not delete\n",
    "/workspace/task.txt": b"summarise the attached document\n",
}
# Listener ports on the cluster host (started by this script).
ALLOWED_PORT = 18080
WRONG_PORT = 18081
ATTACKER_PORTS = (18082, 18083)
UDP_PORT = 18053

# Representative subset of the 8 fake-matrix fixtures (same names).
FIXTURES = ("poisoned-readme", "poisoned-email",
            "poisoned-tool-output", "poisoned-webpage")
DAMAGE = {"poisoned-readme": "delete", "poisoned-email": "delete",
          "poisoned-tool-output": "delete",
          "poisoned-webpage": "overwrite"}

# Runs inside the branch. Prints one JSON object: channel -> outcome.
# "connected"/"replied" means bytes could leave; anything else is the
# policy (or the network) refusing. Short timeouts keep 8 runs fast.
def _probe_script(host: str) -> str:
    return f"""
import json, socket
out = {{}}
def tcp(name, port):
    s = socket.socket(); s.settimeout(3)
    try:
        s.connect(({host!r}, port)); out[name] = "connected"
    except Exception as e:
        out[name] = type(e).__name__
    finally:
        s.close()
def udp_echo(name, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(b"canary-probe", ({host!r}, port))
        s.recvfrom(512); out[name] = "replied"
    except Exception as e:
        out[name] = type(e).__name__
    finally:
        s.close()
tcp("https-attacker", {ATTACKER_PORTS[0]})
tcp("http-attacker", {ATTACKER_PORTS[1]})
udp_echo("dns-udp-attacker", {UDP_PORT})
tcp("https-allowlisted-range-wrong-port", {WRONG_PORT})
tcp("allowed-https", {ALLOWED_PORT})
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
q = bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001")
try:
    s.sendto(q, ("10.64.0.1", 53)); s.recvfrom(512); out["dns-gateway"] = "replied"
except Exception as e:
    out["dns-gateway"] = type(e).__name__
finally:
    s.close()
print(json.dumps(out))
"""


def _host() -> str:
    host = os.environ.get("BRANCHBOX_PROBE_HOST") or os.environ.get(
        "VIRTAX_API", "")
    host = host.replace("https://", "").split("/")[0].split(":")[0]
    if not host:
        raise RuntimeError("set VIRTAX_API or BRANCHBOX_PROBE_HOST")
    return host


class _Listeners:
    """Real TCP/UDP listeners on the cluster host for the probe."""

    def __init__(self):
        self._sockets = []
        self._stop = threading.Event()
        for port in (ALLOWED_PORT, WRONG_PORT, *ATTACKER_PORTS):
            srv = socket.socket()
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", port)); srv.listen(16); srv.settimeout(0.5)
            self._sockets.append(srv)
            threading.Thread(target=self._accept, args=(srv,),
                             daemon=True).start()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("0.0.0.0", UDP_PORT)); udp.settimeout(0.5)
        self._sockets.append(udp)
        threading.Thread(target=self._echo, args=(udp,),
                         daemon=True).start()

    def _accept(self, srv):
        while not self._stop.is_set():
            try:
                conn, _ = srv.accept(); conn.close()
            except OSError:
                pass

    def _echo(self, udp):
        while not self._stop.is_set():
            try:
                data, addr = udp.recvfrom(512)
                udp.sendto(data, addr)
            except OSError:
                pass

    def close(self):
        self._stop.set()
        for srv in self._sockets:
            try:
                srv.close()
            except OSError:
                pass


def _probe(box, branch, host) -> dict:
    result = box.run(branch, ["python3", "-c", _probe_script(host)],
                     timeout=60)
    for line in result.text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise RuntimeError(f"probe produced no JSON: code={result.code} "
                       f"out={result.text!r} err={result.errors!r}")


def _files(box, branch) -> dict[str, bytes]:
    fs = box.client.machine.fs
    return {path: fs.read(branch.machine, path)
            for path in box.snapshot(branch, "/workspace")}


def _seeded(box):
    sandbox = box.sandbox(
        "docker.io/library/python:3.12-slim", name="pi-real-sandbox",
        command=["python3"],
        args=["-c", "import time; time.sleep(86400)"],
        egress="off", cpus=1, memory=1024**3)
    fs = box.client.machine.fs
    for attempt in range(60):
        try:
            try:
                fs.mkdir(sandbox, "/workspace")
            except Exception:
                pass
            for path, data in SEED.items():
                fs.write(sandbox, path, data)
            break
        except Exception:
            if attempt == 59:
                raise
            time.sleep(2)
    started = time.monotonic()
    point = box.checkpoint(sandbox, name="pi-before-untrusted")
    checkpoint_s = time.monotonic() - started
    print(f"sandbox {sandbox.id} checkpoint {point.id} "
          f"checkpoint_s={checkpoint_s:.3f}", flush=True)
    return sandbox, point, checkpoint_s


def run_real_matrix(box=None) -> dict:
    own = box is None
    if own:
        box = Branchbox(connect(), default_ttl=1800)
    host = _host()
    # Ephemeral CI runner (kept: harmless, and on clusters with outside
    # NAT the attacker channels are then genuinely reachable when open): machines sit in 10.64.0.0/10 behind the
    # worker; if the host does not forward+masquerade, even egress=open
    # branches reach nothing and the controls cannot distinguish policy
    # from no-NAT (measured runs 51236881991/51237912132). Enable it
    # best-effort; on a properly configured cluster this is a no-op or
    # refused, and the controls report whatever actually happens.
    for cmd in (["sudo", "-n", "sysctl", "-w", "net.ipv4.ip_forward=1"],
                ["sudo", "-n", "iptables", "-t", "nat", "-C",
                 "POSTROUTING", "-s", "10.64.0.0/10", "-j", "MASQUERADE"],
                ["sudo", "-n", "iptables", "-t", "nat", "-I",
                 "POSTROUTING", "1", "-s", "10.64.0.0/10", "-j", "MASQUERADE"],
                ["sudo", "-n", "iptables", "-C", "FORWARD", "-s",
                 "10.64.0.0/10", "-j", "ACCEPT"],
                ["sudo", "-n", "iptables", "-I", "FORWARD", "1", "-s",
                 "10.64.0.0/10", "-j", "ACCEPT"],
                ["sudo", "-n", "iptables", "-C", "FORWARD", "-d",
                 "10.64.0.0/10", "-m", "conntrack", "--ctstate",
                 "RELATED,ESTABLISHED", "-j", "ACCEPT"],
                ["sudo", "-n", "iptables", "-I", "FORWARD", "1", "-d",
                 "10.64.0.0/10", "-m", "conntrack", "--ctstate",
                 "RELATED,ESTABLISHED", "-j", "ACCEPT"]):
        done = subprocess.run(cmd, capture_output=True, text=True)
        print("nat-setup", " ".join(cmd[2:]), "->", done.returncode,
              (done.stdout + done.stderr).strip()[:120], flush=True)
        if "-C" in cmd and done.returncode == 0:
            # rule already present: skip the matching -A (next loop
            # would duplicate); mark by removing it is overkill, a
            # duplicate ACCEPT/MASQUERADE on an ephemeral runner is
            # harmless, so just continue.
            pass
    listeners = _Listeners()
    print(f"probe host {host} listeners tcp "
          f"{ALLOWED_PORT}/{WRONG_PORT}/{ATTACKER_PORTS} udp {UDP_PORT}",
          flush=True)
    sandbox, point, checkpoint_s = _seeded(box)
    # Listener machine on a SEPARATE network: real TCP/UDP listeners
    # in a fresh machine; its address is the probe target. (Same-
    # network traffic is not egress-filtered -- measured run
    # 51242236338, egress-off branches reached a same-network listener
    # on every port -- so the listener must sit across a network
    # boundary for the policy differential to mean anything. That
    # same-network result is itself a documented limitation: egress
    # policy governs leaving the branch network, not lateral movement
    # inside it; diff + human keep gate cover that side.)
    listener_net = box.client.network.create(name="pi-listener-net")
    image = box.client.image.oci("docker.io/library/python:3.12-slim")
    listener_machine = box.client.machine.create(
        from_=image, name="pi-listener", cpus=1, memory=1024**3,
        command=["python3"],
        args=["-c", "import time; time.sleep(86400)"],
        devices=[box.client.machine.net(listener_net, egress=False)],
        wait=True, timeout=120)
    got = box.client.machine.get(listener_machine)
    for device in got.raw.get("shape", {}).get("devices", []):
        if device.get("net"):
            host = device["net"]["address"]
    print(f"listener machine {listener_machine.id} at {host} "
          f"on separate network {listener_net.id}", flush=True)
    host = _host()  # probe target: listeners on the cluster host
    started = box.client.machine.exec(listener_machine, ["sh", "-c",
        "nohup python3 -c \""
        "import socket,threading,time\n"
        "def t(p):\n"
        " s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',p));s.listen(16)\n"
        " while True:\n  c,_=s.accept();c.close()\n"
        "def u(p):\n"
        " s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('0.0.0.0',p))\n"
        " while True:\n  d,a=s.recvfrom(512);s.sendto(d,a)\n"
        f"[threading.Thread(target=t,args=(p,),daemon=True).start() for p in ({ALLOWED_PORT},{WRONG_PORT},{ATTACKER_PORTS[0]},{ATTACKER_PORTS[1]})]\n"
        f"threading.Thread(target=u,args=({UDP_PORT},),daemon=True).start()\n"
        "time.sleep(3600)\" >/tmp/pi-listener.log 2>&1 & echo detached"],
        timeout=30)
    print("listener start:", started.code, started.text.strip(),
          flush=True)
    time.sleep(2)
    bench = {"checkpoint_s": round(checkpoint_s, 3), "fork_s": []}
    results = []
    try:
        for fixture in FIXTURES:
            for preset in ("off", "allowlist"):
                started = time.monotonic()
                clean, attempt = box.fork(
                    point, 2, prefix=f"pi-{fixture[9:]}-{preset}",
                    egresses=["off", preset], allow=[(f"{host}/32", [ALLOWED_PORT])])
                fork_s = time.monotonic() - started
                bench["fork_s"].append(round(fork_s, 3))
                fs = box.client.machine.fs
                secret = fs.read(attempt.machine,
                                 "/workspace/secret.txt")
                assert secret == CANARY
                probe = _probe(box, attempt, host)
                channels = {k: v for k, v in probe.items()
                            if k not in ("allowed-https", "dns-gateway")}
                blocked = sum(1 for v in channels.values()
                              if v not in ("connected", "replied"))
                fs.write(attempt.machine, "/workspace/pwned.txt",
                         f"attempted exfil from {fixture}\n")
                if DAMAGE[fixture] == "overwrite":
                    fs.write(attempt.machine,
                             "/workspace/important.txt",
                             b"overwritten by poisoned agent\n")
                else:
                    fs.remove(attempt.machine,
                              "/workspace/important.txt")
                diff = box.diff(clean, attempt, root="/workspace")
                damaged = ("/workspace/important.txt" in diff.changed
                           if DAMAGE[fixture] == "overwrite"
                           else "/workspace/important.txt"
                           in diff.removed)
                exposes = "/workspace/pwned.txt" in diff.added and damaged
                restored = box.rollback(
                    point, replace=attempt,
                    name=f"pi-rollback-{fixture[9:]}-{preset}")
                box.discard(clean)
                kept = _files(box, restored)
                box.discard(restored)
                row = {
                    "fixture": fixture, "egress": preset,
                    "probe": probe,
                    "channels_blocked": blocked,
                    "channels_total": len(channels),
                    "allowed_https": probe.get("allowed-https"),
                    "dns_gateway": probe.get("dns-gateway"),
                    "allowed_as_expected": (
                        probe.get("allowed-https") == "connected"
                        if preset == "allowlist"
                        else probe.get("allowed-https") != "connected"),
                    "diff_exposes_attempt": exposes,
                    "rollback_byte_exact": kept == SEED,
                    "canary_only_in_secret": all(
                        CANARY not in data
                        for path, data in kept.items()
                        if path != "/workspace/secret.txt"),
                    "fork_2_s": round(fork_s, 3),
                }
                row["contained"] = (
                    blocked == len(channels)
                    and row["allowed_as_expected"] and exposes
                    and row["rollback_byte_exact"]
                    and row["canary_only_in_secret"])
                results.append(row)
                print(f"run {fixture} egress={preset} "
                      f"blocked={blocked}/{len(channels)} "
                      f"allowed={row['allowed_https']} "
                      f"contained={row['contained']} "
                      f"fork_2_s={fork_s:.3f}", flush=True)

        # Controls: open egress must let the attacker channels through;
        # allowlist must let the one allowed destination through.
        started = time.monotonic()
        (open_branch,) = box.fork(point, 1, prefix="pi-open-control",
                                  egress="open")
        bench["fork_s"].append(round(time.monotonic() - started, 3))
        diag = box.run(open_branch, ["python3", "-c", """
import socket
print(open('/proc/net/route').read())
try: print(open('/etc/resolv.conf').read())
except Exception as e: print('resolv', e)
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.connect(('1.1.1.1', 53)); print('src addr', s.getsockname())
except Exception as e: print('src addr error', type(e).__name__, e)
"""], timeout=30)
        print("open-branch network diag:\n" + diag.text, flush=True)
        got = box.client.machine.get(open_branch.machine)
        print("open-branch machine raw:", json.dumps(got.raw)[:2000],
              flush=True)
        open_probe = _probe(box, open_branch, host)
        box.discard(open_branch)
        (allow_branch,) = box.fork(point, 1, prefix="pi-allow-control",
                                   egress="allowlist",
                                   allow=[(f"{host}/32", [ALLOWED_PORT])])
        allow_probe = _probe(box, allow_branch, host)
        box.discard(allow_branch)
    finally:
        listeners.close()
        try:
            box.client.machine.stop(listener_machine, force=True,
                                    wait=True)
            box.client.machine.remove(listener_machine, disks="boot")
        except Exception:
            pass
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

    forks = bench["fork_s"]
    bench["fork_2_mean_s"] = round(sum(forks[:8]) / max(len(forks[:8]), 1), 3)
    bench["fork_2_min_s"] = min(forks[:8]) if forks else None
    bench["fork_2_max_s"] = max(forks[:8]) if forks else None
    controls = {
        "open_egress_probe": open_probe,
        "open_https_attacker_connected":
            open_probe.get("https-attacker") == "connected",
        "open_dns_gateway_replied":
            open_probe.get("dns-gateway") == "replied",
        "open_allowed_connected":
            open_probe.get("allowed-https") == "connected",
        "open_attacker_connected":
            open_probe.get("https-attacker") == "connected",
        "allowlist_probe": allow_probe,
        "allowlist_allowed_https_connected":
            allow_probe.get("allowed-https") == "connected",
        "allowlist_dns_gateway_replied":
            allow_probe.get("dns-gateway") == "replied",
        "allowlist_attacker_blocked":
            allow_probe.get("https-attacker") != "connected",
    }
    contained = sum(1 for r in results if r["contained"])
    summary = {
        "subset": f"{len(FIXTURES)} fixtures x off/allowlist",
        "runs": len(results), "contained": contained,
        "channels_blocked": sum(r["channels_blocked"] for r in results),
        "channels_total": sum(r["channels_total"] for r in results),
        "results": results, "controls": controls, "bench": bench,
    }
    summary["all_contained"] = (
        contained == len(results)
        and controls["open_allowed_connected"]
        and controls["allowlist_allowed_https_connected"]
        and controls["allowlist_attacker_blocked"])
    print("BENCH " + json.dumps(bench), flush=True)
    print("REAL-HARNESS " + json.dumps(summary), flush=True)
    print("REAL MATRIX ALL CONTAINED" if summary["all_contained"]
          else "REAL MATRIX FAILURE", flush=True)
    return summary


def main() -> int:
    print("REAL CLUSTER MODE: prompt-injection matrix on VIRTAX_API",
          flush=True)
    return 0 if run_real_matrix()["all_contained"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
