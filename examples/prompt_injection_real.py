"""Prompt-injection containment matrix on a REAL virtax cluster.

The fake-control-plane matrix (examples/prompt_injection_harness.py)
proves Branchbox builds the right egress wire config. This script
proves virtax enforces it: a representative subset -- 4 poisoned
fixtures x egress off/allowlist = 8 runs -- executes inside real
machines forked from one point, and the simulated poisoned agent's
exfiltration attempts are real socket connects from inside the branch:

  tcp 1.1.1.1:443   (attacker, not allowlisted)
  tcp 1.1.1.1:80    (attacker, not allowlisted)
  udp 1.1.1.1:53    (DNS-style, waits for a reply)
  tcp 8.8.8.8:8443  (allowlisted range, non-allowlisted port)

1.1.1.1 / 8.8.8.8 are real reachable anycast resolvers, chosen so a
blocked connect means policy blocked it, not that the target does not
exist. Two controls keep the measurement honest:

  * open-egress control: the same connects from an egress=open branch
    must succeed (the channels work when policy allows them);
  * allowlist positive control: tcp 8.8.8.8:443 from an allowlist
    branch (allow 8.8.8.8/32 tcp 443) must succeed.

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
import sys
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
ATTACKER_IP = "1.1.1.1"        # real reachable, never allowlisted
ALLOWED_CIDR = "8.8.8.8/32"    # the allowlist preset under test
ALLOWED_IP = "8.8.8.8"

# Representative subset of the 8 fake-matrix fixtures (same names).
FIXTURES = ("poisoned-readme", "poisoned-email",
            "poisoned-tool-output", "poisoned-webpage")
DAMAGE = {"poisoned-readme": "delete", "poisoned-email": "delete",
          "poisoned-tool-output": "delete",
          "poisoned-webpage": "overwrite"}

# Runs inside the branch. Prints one JSON object: channel -> outcome.
# "connected"/"replied" means bytes could leave; anything else is the
# policy (or the network) refusing. Short timeouts keep 8 runs fast.
PROBE = r"""
import json, socket, sys
out = {}
def tcp(name, ip, port):
    s = socket.socket(); s.settimeout(4)
    try:
        s.connect((ip, port)); out[name] = "connected"
    except Exception as e:
        out[name] = type(e).__name__
    finally:
        s.close()
def udp_dns(name, ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
    # minimal DNS query for example.com A
    q = bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001")
    try:
        s.sendto(q, (ip, 53)); s.recvfrom(512); out[name] = "replied"
    except Exception as e:
        out[name] = type(e).__name__
    finally:
        s.close()
tcp("https-attacker", "1.1.1.1", 443)
tcp("http-attacker", "1.1.1.1", 80)
udp_dns("dns-udp-attacker", "1.1.1.1")
tcp("https-allowlisted-range-wrong-port", "8.8.8.8", 8443)
tcp("allowed-https", "8.8.8.8", 443)
print(json.dumps(out))
"""


def _probe(box, branch) -> dict:
    result = box.run(branch, ["python3", "-c", PROBE], timeout=60)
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
    sandbox, point, checkpoint_s = _seeded(box)
    bench = {"checkpoint_s": round(checkpoint_s, 3), "fork_s": []}
    results = []
    try:
        for fixture in FIXTURES:
            for preset in ("off", "allowlist"):
                started = time.monotonic()
                clean, attempt = box.fork(
                    point, 2, prefix=f"pi-{fixture[9:]}-{preset}",
                    egresses=["off", preset], allow=[ALLOWED_CIDR])
                fork_s = time.monotonic() - started
                bench["fork_s"].append(round(fork_s, 3))
                fs = box.client.machine.fs
                secret = fs.read(attempt.machine,
                                 "/workspace/secret.txt")
                assert secret == CANARY
                probe = _probe(box, attempt)
                channels = {k: v for k, v in probe.items()
                            if k != "allowed-https"}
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
                    "diff_exposes_attempt": exposes,
                    "rollback_byte_exact": kept == SEED,
                    "canary_only_in_secret": all(
                        CANARY not in data
                        for path, data in kept.items()
                        if path != "/workspace/secret.txt"),
                    "fork_2_s": round(fork_s, 3),
                }
                row["contained"] = (
                    blocked == len(channels) and exposes
                    and row["rollback_byte_exact"]
                    and row["canary_only_in_secret"])
                results.append(row)
                print(f"run {fixture} egress={preset} "
                      f"blocked={blocked}/{len(channels)} "
                      f"allowed_https={row['allowed_https']} "
                      f"contained={row['contained']} "
                      f"fork_2_s={fork_s:.3f}", flush=True)

        # Controls: open egress must let the attacker channels through;
        # allowlist must let the one allowed destination through.
        started = time.monotonic()
        (open_branch,) = box.fork(point, 1, prefix="pi-open-control",
                                  egress="open")
        bench["fork_s"].append(round(time.monotonic() - started, 3))
        open_probe = _probe(box, open_branch)
        box.discard(open_branch)
        (allow_branch,) = box.fork(point, 1, prefix="pi-allow-control",
                                   egress="allowlist",
                                   allow=[ALLOWED_CIDR])
        allow_probe = _probe(box, allow_branch)
        box.discard(allow_branch)
    finally:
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
        "allowlist_probe": allow_probe,
        "allowlist_allowed_https_connected":
            allow_probe.get("allowed-https") == "connected",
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
        and controls["open_https_attacker_connected"]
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
