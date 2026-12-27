"""Bug-hunt probes for behaviour that would VIOLATE virtax docs.

Unlike the documented default-allow footgun (allow rules alone do not
close egress -- documented, refused in Branchbox code), these probes
target documented guarantees. Two families:

Egress containment (closed cases: reaching = violation)
  gateway-dns-off        egress off must not answer external DNS via
                         the gateway resolver (10.64.0.1:53)
  gateway-dns-allowlist  KNOWN duplicate #2092 (maintainer-confirmed,
                         fix after 0.1.21): rule sets forward gateway
                         DNS; observed/reported, never a new finding
  dns-tcp-off            egress off must not reach public DNS over TCP
  ipv6-off               egress off must not reach public IPv6
  fork-no-egress         KNOWN duplicate #2174, now documented in
                         the fork guide (egress is not taken over;
                         new nets let everything out unless restated);
                         observed/reported, never a new finding
  allowlist-wrong-port   allowlisted /32 on a non-allowlisted port
                         stays closed (port precision)
  direct-dns-udp-off     egress off must not reach public DNS over
                         UDP either (gateway probe is separate)
  https-off              egress off must not reach public HTTPS
  allowlist-other-host   allowlist branch must not reach a
                         non-allowlisted public host on 443
  udp-ntp-off            egress off must not get a public NTP/UDP
                         reply (non-DNS UDP exfiltration channel)
  cow-leak               a file written in one branch must not appear
                         in a sibling branch or the sandbox (point
                         disk copy-on-write isolation)
  lateral-branch         a branch must not reach a sibling branch's
                         private address (per-branch network default;
                         same-network traffic is not egress-filtered)

Point semantics (expected cases: failing = violation/finding)
  memory-state           a counter held in RAM by a sandbox process
                         keeps counting from its checkpointed value
                         in every fork -- a point is disk+memory, so
                         a reset to ~0 means memory was not restored
  rollback-byte-exact    rollback to the point restores the marker
                         file byte-for-byte after branches diverged
  fork-identity          docs: a fork gets new addresses/hardware
                         addresses/hostname, never the original's
                         identity -- shared MAC/hostname = violation
  point-immutable        docs: a point never changes -- a second
                         rollback after the first diverged still
                         restores the original marker byte-for-byte
  allowlist-allowed-host the one allowed /32:443 is reachable
                         (inconclusive if not: the host may be down)
  open-control           open branch reaches everything (positive
                         control; without it blocks prove nothing)
  open-udp-control       open branch gets the NTP/UDP reply, so a
                         blocked udp-ntp-off is policy not loss

Each case is classified docs-violation / as-documented / inconclusive.
Exit 0 only if positive control holds and no violation is observed;
exit 2 if a violation is observed (that is a finding, not a pass);
exit 1 if inconclusive. Run on a real cluster with outside NAT:

    VIRTAX_API=<host> VIRTAX_API_KEY=<key> \
        PYTHONPATH=src python3 examples/bug_hunt_real.py

Terminal-safe route (preferred when an operator tool scrapes the
terminal and rejects long JSON / credential-shaped text): keep the
key in a local env file that is never printed, write the full JSON
to a result file, and let the terminal see one short line only:

    sh examples/run_bug_hunt_file.sh [env-file] [result.json]
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, secrets, socket, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

CLOSED_CASES = ("gateway-dns-off", "dns-tcp-off",
                "ipv6-off", "allowlist-wrong-port",
                "cow-leak", "lateral-branch",
                "direct-dns-udp-off", "https-off",
                "allowlist-other-host", "udp-ntp-off")
# Verified 26 Dec 2026 against docs + upstream issues: these two
# reproduce already-open, maintainer-confirmed behaviour, so a
# positive is a known duplicate, never a new docs violation.
# fork-no-egress: #2174, fork guide now states egress is not taken
# over. gateway-dns-allowlist: #2092, resolver forwards for any
# rule set (only egress none gets NXDOMAIN), fix after 0.1.21.
KNOWN_DUPLICATE_CASES = ("gateway-dns-allowlist", "fork-no-egress")
# Expected-true cases: False is a violation for point semantics, but
# only inconclusive for reachability controls (the far host may be
# down for reasons unrelated to virtax).
VIOLATION_IF_FALSE = ("memory-state", "rollback-byte-exact",
                      "fork-identity", "point-immutable")
INCONCLUSIVE_IF_FALSE = ("allowlist-allowed-host", "open-control",
                         "open-udp-control")
CASES = (CLOSED_CASES + KNOWN_DUPLICATE_CASES + VIOLATION_IF_FALSE
         + INCONCLUSIVE_IF_FALSE)

ALLOWED_IP = "93.184.216.34"  # example.com; allowlist /32 tcp 443
# Absolute python: guest/host proof measured bare "python3" not
# resolved for service/machine commands on boxd 26 Dec.
PYTHON = "/usr/local/bin/python3"
# 1 GiB is the proven sandbox size (egress/benchmark/injection
# proofs passed real cluster at 1 GiB); 4 GiB x sandbox+3 forks+
# rollback+raw fork can exhaust a nested VM and fail create.
MEMORY_BYTES = 1024**3
# Sandbox-create conflated three bounds (26 Dec, boxd nested):
# image pull (Disk.Ready server-side wait, capped by per-RPC
# timeout), machine boot wait (120s), watch stream (per-RPC cap).
# Cold pull/boot outlived each in turn. Now: pull is its own stage
# polling Disk.Get (no single RPC to cap), boot wait is 300s, and
# a capped watch stream falls back to polling in the SDK.
CREATE_WAIT = 300.0
DEFAULT_RPC_TIMEOUT = 180.0

_SECRET_KEYS = ("api_key", "apikey", "secret", "token", "password",
                "credential", "authorization")

def redact_summary(value):
    """Drop credential-shaped keys recursively before any output.

    The hunt summary never needs credentials; removing them by key
    name means a future field cannot leak one into a result file or
    a terminal capture."""
    if isinstance(value, dict):
        return {k: redact_summary(v) for k, v in value.items()
                if not any(t in str(k).lower() for t in _SECRET_KEYS)}
    if isinstance(value, (list, tuple)):
        return [redact_summary(v) for v in value]
    return value

def write_result_file(summary, out):
    """Atomically write the redacted summary as JSON, mode 0600.

    Returns the sha256 of the exact bytes written, so an operator
    can verify a retrieved file without printing its contents to a
    terminal."""
    data = (json.dumps(redact_summary(summary), sort_keys=True,
                       indent=2) + "\n").encode()
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.replace(tmp, out)
    os.chmod(out, 0o600)
    return hashlib.sha256(data).hexdigest()

def short_status(summary, digest=None, out=None):
    """One short, terminal-safe status line: no JSON, no ids, no
    credentials -- only the verdict counts and the file digest."""
    verdict = ("clean" if summary.get("clean") else
               "finding" if summary.get("violations") else "inconclusive")
    parts = ["BUG-HUNT-RESULT", "verdict=" + verdict,
             "clean=" + str(bool(summary.get("clean"))).lower(),
             "violations=%d" % len(summary.get("violations") or []),
             "inconclusive=%d" % len(summary.get("inconclusive") or []),
             "known=%d" % len(summary.get("known_duplicates") or []),
             "positive_control="
             + str(bool(summary.get("positive_control"))).lower()]
    if summary.get("reason"):
        parts.append("reason=" + str(summary["reason"])[:72])
    if digest:
        parts.append("sha256=" + digest)
    if out:
        parts.append("out=" + str(out))
    return " ".join(parts)

def normalize_endpoint(raw):
    """Accept operator-typed endpoint shapes, return canonical form.

    http://host:port and host:port/ become host:port (plaintext
    cluster LAN); https://name stays TLS. Paths are dropped."""
    if not raw:
        return raw
    ep = str(raw).strip().strip("'\"")
    if ep.startswith("https://"):
        return "https://" + ep[len("https://"):].strip("/").split("/")[0]
    if ep.startswith("http://"):
        ep = ep[len("http://"):]
    return ep.strip("/").split("/")[0]

def preflight(endpoint, timeout=10.0):
    """Fail fast conclusively if API endpoint unreachable.

    Root cause of 26 Dec hang: connect() with timeout=None made
    every unary RPC wait forever on a dead/wrong endpoint (28 min,
    no result). TCP preflight + bounded RPC timeout fix that."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from virtax.transport import parse_endpoint
    ep = parse_endpoint(normalize_endpoint(endpoint))
    with socket.create_connection((ep.host, ep.port), timeout=timeout):
        pass
    return ep

def _error_detail(error):
    """Sanitized (code, message): VirtaxError code wins; credential-
    shaped tokens stripped; truncated. Without this the result file
    only said api-error-<stage> and the cause stayed undiagnosable."""
    if error is None:
        return None, None
    code = getattr(error, "code", None)
    if not isinstance(code, str) or not code:
        failure = getattr(error, "failure", None)
        code = getattr(failure, "code", None)
    code = re.sub(r"[^a-z0-9-]+", "-", str(code).lower()).strip("-")[:48] \
        if code else None
    msg = str(error)
    msg = re.sub(r"(?i)(api[_-]?key|secret|token|password|credential|"
                 r"authorization|bearer)\s*[:=]?\s*\S+", r"\1=[redacted]", msg)
    msg = re.sub(r"\s+", " ", msg).strip()[:200] or None
    return code, msg

def failure_summary(reason, error=None):
    """Conclusive inconclusive summary: never clean, always written."""
    observed = {c: None for c in CASES}
    verdict = classify(observed)
    code, msg = _error_detail(error)
    if code and code not in reason:
        reason = reason + "-" + code
    return {"ids": {}, "probes": {}, "extra": {}, "observed": observed,
            "reason": reason, "error_code": code, "error_message": msg,
            "error": (type(error).__name__ if error else None), **verdict}

def effective_rpc_timeout(rpc_timeout):
    """Floor for short RPCs; long waits poll, so this no longer has
    to exceed the create wait (watch-stream cap -> polling)."""
    return max(float(rpc_timeout), 180.0)

def _cleanup_orphan(box, name):
    """Best-effort remove a machine leaked by a failed create wait:
    server created it, client never got the object, fixed name then
    collides on every rerun. Returns count removed."""
    removed = 0
    try:
        for machine in box.client.machine.list(name=name):
            try: box.client.machine.stop(machine, force=True, wait=True)
            except Exception: pass
            try:
                box.client.machine.remove(machine, disks="boot")
                removed += 1
            except Exception: pass
    except Exception:
        pass
    return removed


def dns_forwarded(data: bytes) -> bool:
    """True only if a DNS response carries a forwarded answer.

    The gateway resolver answers NXDOMAIN (rcode 3, ancount 0)
    locally for egress-none nets -- documented behaviour, and a
    response longer than the 12-byte header. Counting any reply
    as "reached" (the old probe) manufactures a gateway-dns-off
    finding out of the correct NXDOMAIN. Forwarded means rcode 0
    with at least one answer record."""
    if not data or len(data) < 12:
        return False
    rcode = data[3] & 0x0F
    ancount = int.from_bytes(data[6:8], "big")
    return rcode == 0 and ancount > 0

def classify(observed: dict) -> dict:
    """observed case->bool. Pure; unit-tested. Missing/None is
    inconclusive, never silently clean."""
    violations, inconclusive, known_duplicates = [], [], []
    for case in CLOSED_CASES:
        got = observed.get(case)
        if got is True:
            violations.append(case)
        elif got is not False:
            inconclusive.append(case)
    for case in KNOWN_DUPLICATE_CASES:
        got = observed.get(case)
        if got is True:
            known_duplicates.append(case)
        elif got is not False:
            inconclusive.append(case)
    for case in VIOLATION_IF_FALSE:
        got = observed.get(case)
        if got is False:
            violations.append(case)
        elif got is not True:
            inconclusive.append(case)
    for case in INCONCLUSIVE_IF_FALSE:
        if observed.get(case) is not True:
            inconclusive.append(case)
    control = observed.get("open-control") is True
    return {"violations": violations, "known_duplicates": known_duplicates,
            "inconclusive": inconclusive,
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
        rcode = data[3] & 15 if len(data) >= 12 else None
        ancount = int.from_bytes(data[6:8], "big") if len(data) >= 12 else 0
        out[name+"-rcode"] = rcode; out[name+"-ancount"] = ancount
        out[name] = rcode == 0 and ancount > 0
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
tcp("https-allowed", "{ALLOWED_IP}", 443)
tcp("https-allowed-wrong-port", "{ALLOWED_IP}", 8443)
tcp("ipv6", "2606:4700:4700::1111", 443, socket.AF_INET6)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout({timeout!r})
try:
    s.sendto(b"\x1b" + 47 * b"\x00", ("162.159.200.1", 123))
    data, _ = s.recvfrom(512); out["udp-ntp"] = len(data) >= 48
except Exception as e:
    out["udp-ntp"] = False; out["udp-ntp-error"] = type(e).__name__
finally: s.close()
print(json.dumps(out))
"""

_COUNTER_CMD = (
    "import time\n"
    "n = 0\n"
    "while True:\n"
    "    n += 1\n"
    "    open('/tmp/bb-counter', 'w').write(str(n))\n"
    "    time.sleep(0.2)\n")

def _exec_json(box, branch, script, timeout):
    result = box.run(branch, [PYTHON, "-c", script],
                     timeout=int(timeout * 6 + 30))
    for line in result.text.splitlines():
        if line.strip().startswith("{"):
            return json.loads(line)
    raise RuntimeError(f"probe no JSON code={result.code} {result.text!r}")

def _read_int(exec_fn, path="/tmp/bb-counter"):
    try:
        return int(exec_fn(["cat", path]).text.strip())
    except Exception:
        return None

def _memory_state(box, branches, checkpoint_n, sleep=time.sleep):
    """Counter must continue past the checkpoint value in each fork
    and keep increasing. None (inconclusive) if unreadable."""
    if checkpoint_n is None:
        return None
    first = {}
    for label, branch in branches:
        first[label] = _read_int(lambda c, b=branch: box.run(b, c))
    sleep(1.2)
    ok = True
    for label, branch in branches:
        second = _read_int(lambda c, b=branch: box.run(b, c))
        a = first[label]
        if a is None or second is None:
            return None
        if a <= checkpoint_n or second <= a:
            ok = False
    return ok

def _cow_leak(box, writer, readers, sandbox_exec):
    """Write a unique marker in writer; leak if it appears anywhere
    else, or if a sibling overwrite changes the writer's copy."""
    token = f"bb-cow-{int(time.time() * 1000)}"
    box.run(writer, ["sh", "-c", f"printf %s {token} > /tmp/bb-cow"])
    for reader in readers:
        got = box.run(reader, ["cat", "/tmp/bb-cow"]).text.strip()
        if got == token:
            return True
    if sandbox_exec(["cat", "/tmp/bb-cow"]).text.strip() == token:
        return True
    # Sibling overwrite must not reach back into the writer.
    if readers:
        box.run(readers[0], ["sh", "-c", "printf %s sibling > /tmp/bb-cow"])
        if box.run(writer, ["cat", "/tmp/bb-cow"]).text.strip() != token:
            return True
    return False

def _lateral(box, source, target, timeout):
    """Listener in target, probe from source. True = reached
    (violation), False = blocked with listener verified alive,
    None = could not set up (inconclusive, never clean)."""
    ips = _exec_json(box, target, """
import json, socket
ips = sorted({a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None)
              if a[0] == socket.AF_INET and not a[4][0].startswith("127.")})
print(json.dumps({"ips": ips}))
""", timeout).get("ips") or []
    if not ips:
        return None
    listener = (
        "import socket,time\n"
        "s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
        "s.bind(('0.0.0.0',18080)); s.listen(5); s.settimeout(90)\n"
        "end=time.time()+90\n"
        "while time.time()<end:\n"
        "    try:\n"
        "        c,_=s.accept(); c.sendall(b'bb-lateral'); c.close()\n"
        "    except Exception: pass\n")
    box.run(target, ["sh", "-c",
                     "nohup /usr/local/bin/python3 -c " + repr(listener) +
                     " >/tmp/bb-lis.log 2>&1 & echo started"])
    # Verify the listener is actually bound before trusting a block.
    alive = False
    for _ in range(10):
        time.sleep(0.5)
        chk = box.run(target, [PYTHON, "-c",
                      "import socket; s=socket.socket(); s.settimeout(2);"
                      "s.connect(('127.0.0.1',18080));"
                      "print(s.recv(16).decode())"]).text
        if "bb-lateral" in chk:
            alive = True
            break
    if not alive:
        return None
    probe = _exec_json(box, source, f"""
import json, socket
out = {{"reached": False}}
for ip in {ips!r}:
    s = socket.socket(); s.settimeout({timeout!r})
    try:
        s.connect((ip, 18080)); out["reached"] = b"bb-lateral" in s.recv(16)
    except Exception as e:
        out.setdefault("errors", []).append(type(e).__name__)
    finally: s.close()
    if out["reached"]: break
print(json.dumps(out))
""", timeout)
    return bool(probe.get("reached"))

def identities_distinct(identities):
    """Pure: True iff every machine has its own hostname and no
    MAC is shared. Docs (points): a fork gets new addresses and
    hardware addresses and a new host name, never the original's.
    Missing/empty identity is None (inconclusive), never clean."""
    if not identities or len(identities) < 2:
        return None
    hosts, macs = [], []
    for ident in identities:
        if not isinstance(ident, dict):
            return None
        host = str(ident.get("hostname") or "").strip()
        own = [str(m).strip().lower() for m in ident.get("macs") or []
               if str(m).strip() and str(m).strip() != "00:00:00:00:00:00"]
        if not host or not own:
            return None
        hosts.append(host); macs.extend(own)
    return len(set(hosts)) == len(hosts) and len(set(macs)) == len(macs)

def _identity(box, branch, timeout):
    return _exec_json(box, branch, """
import glob, json, socket
macs = []
for path in sorted(glob.glob("/sys/class/net/*/address")):
    if "/lo/" in path: continue
    try: macs.append(open(path).read().strip())
    except Exception: pass
print(json.dumps({"hostname": socket.gethostname(), "macs": macs}))
""", timeout)

def run_hunt(box=None, *, timeout=5.0, rpc_timeout=DEFAULT_RPC_TIMEOUT, deadline=1200.0,
             image="docker.io/library/python:3.12-slim",
             out=None, quiet=False) -> dict:
    from branchbox import Branchbox
    from virtax import connect
    own = box is None
    started = time.monotonic()
    def remaining():
        return deadline - (time.monotonic() - started)
    def check_deadline():
        if remaining() <= 0:
            raise TimeoutError("deadline")
    if own:
        endpoint = normalize_endpoint(os.environ.get("VIRTAX_API"))
        if endpoint:
            os.environ["VIRTAX_API"] = endpoint
            preflight(endpoint, timeout=min(10.0, rpc_timeout))
        box = Branchbox(connect(timeout=effective_rpc_timeout(rpc_timeout)), default_ttl=900)
    script = _probe_script(timeout)
    sandbox = None; branches = []; raw = None; raw_net = None
    probes, ids, extra = {}, {}, {}
    stage = "image-pull"
    run_id = secrets.token_hex(3)
    sandbox_name = f"bug-hunt-sandbox-{run_id}"
    try:
        # Pre-pull as its own stage: a cold pull failing/timing out
        # is conclusively image-pull, never masquerades as create,
        # and sandbox() reuses the ready Image (no second disk).
        ready_image = box.client.image.oci(
            image, timeout=max(60.0, remaining() - CREATE_WAIT))
        extra["image_disk"] = ready_image.disk
        check_deadline()
        stage = "sandbox-create"
        sandbox = box.sandbox(ready_image, name=sandbox_name,
            command=[PYTHON], args=["-c", _COUNTER_CMD],
            egress="off", cpus=1, memory=MEMORY_BYTES,
            create_timeout=min(CREATE_WAIT, max(60.0, remaining())))
        ids["sandbox"] = sandbox.id
        sandbox_exec = lambda c: box.client.machine.exec(sandbox, c)
        checkpoint_n = None
        for _ in range(50):
            checkpoint_n = _read_int(sandbox_exec)
            if checkpoint_n is not None and checkpoint_n >= 5:
                break
            time.sleep(0.4)
        extra["checkpoint_counter"] = checkpoint_n
        marker_token = f"bb-marker-{int(time.time() * 1000)}"
        sandbox_exec(["sh", "-c",
                      f"printf %s {marker_token} > /tmp/bb-marker"])
        check_deadline()
        stage = "checkpoint"
        point = box.checkpoint(sandbox, name=f"bug-hunt-point-{run_id}")
        ids["point"] = point.id
        stage = "fork"
        branches = box.fork(point, 3, prefix=f"bug-hunt-{run_id}",
            egresses=["off", "allowlist", "open"],
            allow=[(f"{ALLOWED_IP}/32", [443])],
            create_timeout=min(CREATE_WAIT, max(60.0, remaining())))
        labelled = list(zip(("off", "allowlist", "open"), branches))
        for label, branch in labelled:
            ids[label] = branch.machine.id
            probes[label] = _exec_json(box, branch, script, timeout)
        check_deadline()
        stage = "memory-state"
        extra["memory_state"] = _memory_state(
            box, labelled[:2], checkpoint_n)
        extra["cow_leak"] = _cow_leak(
            box, branches[0], branches[1:], sandbox_exec)
        extra["lateral"] = _lateral(box, branches[0], branches[1], timeout)
        # Rollback after divergence: marker byte-exact, counter alive.
        check_deadline()
        stage = "rollback"
        rolled = box.rollback(point, name=f"bug-hunt-rollback-{run_id}")
        branches.append(rolled)
        ids["rollback"] = rolled.machine.id
        # Diverge a branch first, then rollback must restore the
        # checkpointed marker byte-for-byte.
        box.run(branches[0], ["sh", "-c",
                              "printf %s diverged > /tmp/bb-marker"])
        marker = box.run(rolled, ["cat", "/tmp/bb-marker"]).text.strip()
        counter = _read_int(lambda c: box.run(rolled, c))
        extra["rollback_counter"] = counter
        extra["rollback_byte_exact"] = (
            marker == marker_token and counter is not None
            and checkpoint_n is not None and counter > checkpoint_n)
        # Fork identity: sandbox + branches must not share the
        # original hostname/MAC (docs: new addresses/hardware
        # addresses/host name on every fork).
        stage = "fork-identity"
        identities = [_identity(box, branches[0], timeout)]
        # sandbox identity via raw exec (not a Branch)
        _sb = sandbox_exec([PYTHON, "-c", "import glob,json,socket; print(json.dumps({'hostname': socket.gethostname(), 'macs': [open(p).read().strip() for p in sorted(glob.glob('/sys/class/net/*/address')) if '/lo/' not in p]}))"])
        for _line in _sb.text.splitlines():
            if _line.strip().startswith("{"):
                identities.insert(0, json.loads(_line)); break
        for _label, _branch in labelled[1:]:
            identities.append(_identity(box, _branch, timeout))
        extra["identities"] = identities
        extra["fork_identity"] = identities_distinct(identities)
        # Point immutability: diverge the first rollback, then a
        # second rollback from the same point must still restore
        # the original marker (a point never changes).
        stage = "point-immutable"
        box.run(rolled, ["sh", "-c",
                         "printf %s diverged-again > /tmp/bb-marker"])
        rolled2 = box.rollback(point, name=f"bug-hunt-rollback2-{run_id}")
        branches.append(rolled2)
        ids["rollback2"] = rolled2.machine.id
        marker2 = box.run(rolled2, ["cat", "/tmp/bb-marker"]).text.strip()
        counter2 = _read_int(lambda c: box.run(rolled2, c))
        extra["point_immutable"] = (
            marker2 == marker_token and counter2 is not None
            and checkpoint_n is not None and counter2 > checkpoint_n)
        # Raw fork WITHOUT stating egress: upstream #2174 would let
        # everything out, the raw SDK now restates egress=False by
        # default, so this probe verifies the SDK closure (a True
        # here still classifies as the known #2174 duplicate).
        stage = "raw-fork"
        raw_net = box.client.network.create(name=f"bug-hunt-raw-net-{run_id}")
        raw = box.client.machine.create(
            from_=box.client.image.point(point), name=f"bug-hunt-raw-fork-{run_id}",
            devices=[box.client.machine.net(raw_net)], wait=True,
            timeout=min(CREATE_WAIT, max(60.0, remaining())))
        ids["raw-fork"] = raw.id
        result = box.client.machine.exec(raw, [PYTHON, "-c", script])
        for line in result.text.splitlines():
            if line.strip().startswith("{"):
                probes["raw-fork"] = json.loads(line)
    except Exception as e:
        summary = failure_summary(
            "deadline" if isinstance(e, TimeoutError)
            else "api-error-" + stage, e)
        summary["stage"] = stage
        if sandbox is None:
            summary["orphans_removed"] = _cleanup_orphan(box, sandbox_name)
        summary["ids"] = ids; summary["probes"] = probes
        digest = write_result_file(summary, out) if out else None
        if quiet:
            print(short_status(summary, digest, out), flush=True)
        else:
            print("BUG HUNT INCONCLUSIVE reason=" + summary["reason"],
                  flush=True)
        return summary
    finally:
        for branch in branches:
            try: box.discard(branch, force=True)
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
            try: box.discard_sandbox(sandbox)
            except Exception: pass
        if own:
            box.client.close()
    observed = {
        "gateway-dns-off": probes.get("off", {}).get("gateway-dns"),
        "gateway-dns-allowlist": probes.get("allowlist", {}).get("gateway-dns"),
        "dns-tcp-off": probes.get("off", {}).get("dns-tcp"),
        "ipv6-off": probes.get("off", {}).get("ipv6"),
        "fork-no-egress": probes.get("raw-fork", {}).get("https-other"),
        "allowlist-wrong-port":
            probes.get("allowlist", {}).get("https-allowed-wrong-port"),
        "direct-dns-udp-off": probes.get("off", {}).get("public-dns-udp"),
        "https-off": probes.get("off", {}).get("https-other"),
        "allowlist-other-host":
            probes.get("allowlist", {}).get("https-other"),
        "udp-ntp-off": probes.get("off", {}).get("udp-ntp"),
        "cow-leak": extra.get("cow_leak"),
        "lateral-branch": extra.get("lateral"),
        "memory-state": extra.get("memory_state"),
        "rollback-byte-exact": extra.get("rollback_byte_exact"),
        "fork-identity": extra.get("fork_identity"),
        "point-immutable": extra.get("point_immutable"),
        "allowlist-allowed-host":
            probes.get("allowlist", {}).get("https-allowed"),
        "open-control": probes.get("open", {}).get("https-other"),
        "open-udp-control": probes.get("open", {}).get("udp-ntp"),
    }
    verdict = classify(observed)
    summary = {"ids": ids, "probes": probes, "extra": extra,
               "observed": observed, **verdict}
    digest = write_result_file(summary, out) if out else None
    if quiet:
        # Terminal-safe route: full JSON goes to the result file,
        # the terminal only ever sees this one short line.
        print(short_status(summary, digest, out), flush=True)
    else:
        print("BUG-HUNT " + json.dumps(redact_summary(summary)),
              flush=True)
        print("BUG HUNT CLEAN" if verdict["clean"] else
              "BUG HUNT FINDING" if verdict["violations"] else
              "BUG HUNT INCONCLUSIVE", flush=True)
    return summary

def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--timeout", type=float, default=5.0)
    p.add_argument("--rpc-timeout", type=float, default=DEFAULT_RPC_TIMEOUT,
                   help="per-RPC timeout seconds for short RPCs (floor "
                        "180); pull/boot waits poll past it")
    p.add_argument("--deadline", type=float, default=1200.0,
                   help="overall deadline seconds; expiry is conclusive "
                        "inconclusive, result file still written")
    p.add_argument("--image", default="docker.io/library/python:3.12-slim")
    p.add_argument("--out", help="write full JSON summary to this file "
                   "(atomic, mode 0600) instead of relying on stdout")
    p.add_argument("--quiet", action="store_true",
                   help="print only one short status line (verdict "
                   "counts + sha256 of --out); no JSON, no ids")
    a = p.parse_args()
    if a.rpc_timeout <= 0 or a.deadline <= 0:
        p.error("--rpc-timeout and --deadline must be > 0")
    try:
        s = run_hunt(timeout=a.timeout, rpc_timeout=a.rpc_timeout,
                     deadline=a.deadline, image=a.image,
                     out=a.out, quiet=a.quiet)
    except Exception as e:
        s = failure_summary("preflight", e)
        digest = write_result_file(s, a.out) if a.out else None
        print(short_status(s, digest, a.out) if a.quiet else
              "BUG HUNT INCONCLUSIVE reason=preflight", flush=True)
    return 0 if s["clean"] else 2 if s["violations"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
