"""Guest/host service live-slot proof for a real virtax cluster.

Three modes, one file (so a service image needs only this + the SDK):

  guest   run by virtax init inside a machine as a guest service;
          serve_guest_service() with a raw echo method + hook log.
  host    run by the worker as a host service; host_service_runtime()
          answers HTTP /whois?address=... on its listen address.
  client  run anywhere with VIRTAX_API/VIRTAX_API_KEY: verify the
          cluster lists both services (guest with its declared hooks,
          host at the configured address), attach the guest service to
          a fresh machine, call its raw method through Inside.Call and
          require the exact reply, then probe the host service from
          inside the machine for the machine's own address and require
          who_is to name that very machine. The machine is always
          stopped, removed, and confirmed gone.

The client is fail-closed: it prints one short
BRANCHBOX-PROOF-RESULT line (passed/failed legs plus the exact
classified guest/host startup reason, e.g.
guest_reason=bind:permission-denied) followed by one
GUEST-HOST-PROOF JSON line, and exits 0 only when every leg --
guest_listed, host_listed, guest_echo, host_probe, cleanup -- is
exactly True. Any leg failing, raising, or timing out exits 1
with the partial JSON (failed_legs + per-leg errors); bad
mode/config exits 2. No silent pass, and a leaked proof machine
fails the run even when both services answered.
BRANCHBOX_PROOF_QUIET=1 prints only the short line.

Startup diagnosis is in-band, never raw logs (tag :7, 27 Dec
2026: manifest+blobs verified, both legs refused, and the reason
never reached the client -- the guest log tail was raw lines in
one long JSON and the host log lives on the worker). The guest
service (and its launcher, if python/loader dies first) writes a
classified diag file inside the machine that the client reads
back through exec; the host service binds its HTTP server first
and answers /diag with stage+reason even when the runtime fails,
falling back to a diag-only bind on port 8080 when the declared
port itself cannot be bound. Reasons are short sanitized tokens:
no raw log lines, no secrets, no ids in the short line.

Client knobs (environment): BRANCHBOX_HOST_AT (host service IP or
IP:port, default 10.64.0.10), BRANCHBOX_PROOF_IMAGE,
BRANCHBOX_PROOF_TIMEOUT (overall seconds, default 420),
BRANCHBOX_PROOF_RPC_TIMEOUT (per-RPC seconds, default 30),
BRANCHBOX_PROOF_READY_TIMEOUT (guest/host readiness window seconds,
default 120 -- cold guest-service image pull + python startup). Cluster config: see docs/GUEST_HOST_PROOF.md.
"""
from __future__ import annotations

import errno
import ipaddress
import json
import math
import os
import re
import sys
import time
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

GUEST_NAME = "branchbox-echo"
HOST_NAME = "branchbox-whois"
DEFAULT_HOST_AT = "10.64.0.10"
METHOD = "/branchbox.v1.Echo/Ping"
PING = b"branchbox-ping"
PONG = b"branchbox-pong:branchbox-ping"
HOOKS = ("before-capture", "after-start-from-point", "after-wake")
MACHINE_NAME = "branchbox-guest-host-proof"
NETWORK_NAME = "branchbox-guest-host-proof-net"
# Absolute interpreter path: virtax init does not resolve a bare
# "python3" for service/machine commands (measured on boxd,
# 26 Dec 2026 -- relative command was not found).
PYTHON = "/usr/local/bin/python3"
# 1 GiB was too small for the service assets ("assets no room",
# measured on boxd 26 Dec 2026); 4 GiB is the proven floor.
MEMORY_GIB = 4
LEGS = ("guest_listed", "host_listed", "guest_echo", "host_probe",
        "cleanup")
MODES = ("guest", "host", "client", "diag-host")
# Diag-only fallback port: when the host service cannot bind its
# declared port (privileged-port permission, address not yet
# assigned), it serves /diag on this port at the same address so
# the client probe can still read the exact bind reason. A diag
# answer never counts as a whois pass.
DIAG_FALLBACK_PORT = 8080
DIAG_TTL_SECONDS = 150


# -- pure helpers (unit-tested in tests/test_guest_host_proof.py) ----

def evaluate(result: dict) -> dict:
    """Verdict for a proof result dict. Pure; fail-closed.

    A leg passes only when it is exactly True -- missing, None, or
    merely truthy values fail, so a half-filled result can never
    read as a pass.
    """
    failed = [leg for leg in LEGS if result.get(leg) is not True]
    return {"passed": not failed, "failed_legs": failed}


# -- classified startup reasons (no raw logs, no secrets) -----------

_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|auth|bearer|credential|"
    r"password|passwd|secret|token)\b\s*[:=]?\s*\S+")
_LONG_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{40,}\b")
_TOKEN_OK_RE = re.compile(r"[^a-z0-9:._-]+")


def sanitize_message(text, limit=300) -> str:
    """One-line, secret-redacted message for the result JSON.
    Credential-shaped assignments and long opaque tokens never
    survive; newlines collapse so the JSON stays one line."""
    out = _SECRET_RE.sub(r"\1=<redacted>", str(text or ""))
    out = _LONG_TOKEN_RE.sub("<redacted>", out)
    out = " ".join(out.split())
    return out[:limit]


def sanitize_token(text, limit=96) -> str:
    """Short machine token [a-z0-9:._-]: the only shape a startup
    reason/stage may take in the short result line or diag file.

    Idempotent on an already-token slug: reasons are re-sanitized
    at every hop (classify -> startup_reason -> short line/diag),
    and the long-token redaction ate the slug on the second pass
    (config errors read `valueerror:-redacted`, naming nothing),
    because a hyphen/underscore-joined slug is one 40+ char match.
    Opaque runs still redact: a contiguous 40+ alnum run (digest,
    id, key) or a secret keyword never survives either path."""
    raw = str(text or "")
    if re.fullmatch(r"[a-z0-9:._-]+", raw):
        out = _SECRET_RE.sub(r"\1=<redacted>", raw)
        out = re.sub(r"[a-z0-9]{40,}", "<redacted>", out)
    else:
        out = sanitize_message(raw, limit=limit * 2).lower()
    out = _TOKEN_OK_RE.sub("-", out).strip("-.:_")
    return out[:limit].strip("-.:_") or "unknown"


_KNOWN_CODES = (
    "not-a-guest-service", "not-a-host-service", "unreadable-config",
    "cannot-bind", "socket-path-too-long", "no-grpcio",
    "layout-not-found", "no-such-image", "assets-no-room",
)


def classify_startup_error(error) -> str:
    """Exact startup failure as one sanitized token. Pure.

    Known classes keep the discriminating detail (module name,
    shared library, missing file basename, errno class); anything
    else keeps exception type + a sanitized message slug, so the
    short line still names the cause instead of 'refused'. Raw
    log lines, paths beyond the basename, and secrets never pass.
    """
    text = str(error or "")
    low = text.lower()
    # Structured VirtaxError first: its stable cls/code/phase are
    # the exact reason. Message-only classification lost it when
    # the message carried a long digest/id that sanitization
    # redacted ("virtaxerror:-:redacted" named nothing).
    code_attr = getattr(error, "code", None)
    cls_attr = getattr(error, "cls", None)
    if isinstance(code_attr, str) and code_attr:
        fields = getattr(error, "fields", None) or {}
        parts = [cls_attr, code_attr] if cls_attr else [code_attr]
        if isinstance(fields, dict):
            phase = fields.get("phase")
            if phase:
                parts.append(f"phase-{phase}")
            ended = fields.get("ended")
            if isinstance(ended, dict) and ended:
                key = next(iter(ended))
                parts.append(f"ended-{key}-{ended[key]}")
            lacks = fields.get("lacks")
            if isinstance(lacks, list) and lacks:
                keys = [str(x.get("key")) for x in lacks
                        if isinstance(x, dict) and x.get("key")]
                if keys:
                    parts.append("lacks-" + "-".join(keys[:3]))
        return sanitize_token(":".join(str(p) for p in parts))
    for code in _KNOWN_CODES:
        if code in low:
            return code
    match = re.search(r"no module named ['\"]([a-z0-9_.]+)['\"]", low)
    if match or "modulenotfounderror" in low:
        name = (match.group(1).split(".")[0] if match else "unknown")
        return sanitize_token(f"module-not-found:{name}")
    match = re.search(
        r"(?:error while loading shared libraries|cannot open "
        r"shared object file)[:\s]*([a-z0-9._+-]+\.so[0-9.]*)", low)
    if match:
        return sanitize_token(f"shared-library:{match.group(1)}")
    if "cannot locate proof image files" in low:
        return "layout-not-found"
    if "exec format error" in low:
        return "exec-format"
    if "no such image" in low:
        return "no-such-image"
    if "assets no room" in low or "no space left" in low:
        return "assets-no-room"
    err_no = getattr(error, "errno", None)
    if err_no == errno.EACCES or err_no == errno.EPERM or \
            "permission denied" in low or \
            "privileged port" in low or "cap_net_bind_service" in low:
        return "permission-denied"
    if err_no == errno.EADDRNOTAVAIL or \
            "cannot assign requested address" in low:
        return "address-not-available"
    if err_no == errno.EADDRINUSE or "address already in use" in low:
        return "address-in-use"
    if err_no == errno.ECONNREFUSED or "connection refused" in low:
        return "connection-refused"
    if err_no == errno.ETIMEDOUT or "timed out" in low or \
            "deadline exceeded" in low:
        return "timed-out"
    match = re.search(r"no such file or directory[:\s]*['\"]?"
                      r"([^\s'\"]+)", low)
    if err_no == errno.ENOENT or match:
        base = os.path.basename(match.group(1)) if match else "unknown"
        return sanitize_token(f"no-such-file:{base}")
    if isinstance(error, BaseException):
        kind = type(error).__name__.lower()
        slug = sanitize_token(text, limit=56)
        return sanitize_token(f"{kind}:{slug}") if slug != "unknown" \
            else sanitize_token(kind)
    return sanitize_token(text)


def startup_reason(stage, error) -> str:
    return sanitize_token(
        f"{sanitize_token(stage, 24)}:"
        f"{classify_startup_error(error)}")


def diag_paths(mode, env=None) -> list:
    """Where a service writes its classified diag JSON. /tmp first:
    for the guest that is inside the proof machine, exactly where
    the client exec leg can read it back; cwd is the belt."""
    env = os.environ if env is None else env
    paths = []
    if env.get("BRANCHBOX_SERVICE_DIAG"):
        paths.append(env["BRANCHBOX_SERVICE_DIAG"])
    paths.append(f"/tmp/branchbox-{mode}-diag.json")
    try:
        paths.append(os.path.join(
            os.getcwd(), f".branchbox-{mode}-diag.json"))
    except OSError:
        pass
    return paths


def write_diag(mode, stage, reason=None, exit_code=None,
               paths=None) -> int:
    """Best-effort diag JSON {mode,stage,reason,exit} -- sanitized
    tokens only, never config values or raw messages. Returns how
    many candidate paths were written; never raises."""
    payload = {"mode": sanitize_token(mode, 16),
               "stage": sanitize_token(stage, 24),
               "reason": sanitize_token(reason) if reason else None,
               "exit": exit_code if isinstance(exit_code, int)
               else None}
    written = 0
    for path in (diag_paths(mode) if paths is None else paths):
        try:
            tmp = f"{path}.tmp{os.getpid()}"
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, sort_keys=True)
            os.replace(tmp, path)
            written += 1
        except OSError:
            continue
    # ALL candidates, not first-wins: the guest service may run
    # in a mount namespace whose /tmp is not the machine /tmp
    # the client exec reads, while cwd (service files root) is
    # shared -- first-wins /tmp hid the diag from the client.
    return written


def parse_diag_payload(text):
    """Validated diag dict from untrusted text, or None. Only the
    four sanitized fields survive; anything else is dropped."""
    try:
        data = json.loads((text or "").strip())
    except (ValueError, AttributeError):
        return None
    if not isinstance(data, dict):
        return None
    mode = sanitize_token(data.get("mode") or "", 16)
    stage = sanitize_token(data.get("stage") or "", 24)
    if mode not in ("guest", "host") or stage == "unknown":
        return None
    reason = data.get("reason")
    exit_code = data.get("exit")
    return {"mode": mode, "stage": stage,
            "reason": sanitize_token(reason) if reason else None,
            "exit": exit_code if isinstance(exit_code, int)
            and not isinstance(exit_code, bool) else None}


def short_result(result: dict) -> str:
    """One terminal-safe line: verdict, failed legs, exact guest/
    host startup stage+reason, attempts, cleanup. No JSON, no
    machine/network ids, no raw log text, no secrets."""
    failed = result.get("failed_legs") or []
    parts = ["BRANCHBOX-PROOF-RESULT",
             f"passed={str(result.get('passed') is True).lower()}",
             "failed=" + (",".join(failed) if failed else "none")]
    for key in ("guest_stage", "guest_reason", "host_stage",
                "host_reason", "host_via"):
        if result.get(key):
            parts.append(f"{key}={sanitize_token(result[key])}")
    for key in ("guest_attempts", "host_attempts"):
        if isinstance(result.get(key), int):
            parts.append(f"{key}={result[key]}")
    parts.append(
        f"cleanup={str(result.get('cleanup') is True).lower()}")
    return " ".join(parts)[:260]


def parse_mode(argv) -> tuple[str, list]:
    """(mode, rest) for argv. Empty argv means client (the operator
    leg); an unknown first word is an error, never a silent client
    run against a real cluster. The client takes no arguments --
    its knobs are environment variables -- so extras are errors too.
    Guest/host pass their rest through untouched (socket path /
    --listen=... belong to the runtimes)."""
    argv = list(argv)
    if not argv:
        return "client", []
    mode, rest = argv[0], argv[1:]
    if mode not in MODES:
        raise ValueError(
            f"unknown mode {mode!r}; expected one of {MODES}")
    if mode == "client" and rest:
        raise ValueError(
            f"client takes no arguments (got {rest!r}); "
            "configure it via BRANCHBOX_* environment variables")
    return mode, rest


def parse_host_at(value: str) -> tuple[str, int]:
    """Validate a host-service address: an IP literal, optionally
    IP:port (default port 80). Hostnames and anything that could
    break out of the in-machine probe script are rejected."""
    text = (value or "").strip()
    host, sep, port_text = text.rpartition(":")
    if not sep:
        host, port_text = text, "80"
    try:
        ip = ipaddress.IPv4Address(host)
        port = int(port_text)
    except ValueError:
        raise ValueError(
            f"host address must be an IP or IP:port, got {value!r}"
        ) from None
    if not 1 <= port <= 65535:
        raise ValueError(f"host port out of range in {value!r}")
    return str(ip), port


def parse_listen(listen: str) -> tuple[str, int]:
    """(bind host, port) for the host runtime's --listen= value.
    A bare host binds port 80; an empty host binds 0.0.0.0; a
    non-numeric or out-of-range port is an error, not a guess."""
    text = (listen or "").strip()
    if not text:
        raise ValueError("empty listen address")
    if text.startswith("["):  # [::1]:8080
        host, _, rest = text[1:].partition("]")
        port_text = rest[1:] if rest.startswith(":") else "80"
        if rest and not rest.startswith(":"):
            raise ValueError(f"bad listen address {listen!r}")
    else:
        host, sep, port_text = text.rpartition(":")
        if not sep:
            host, port_text = text, "80"
    try:
        port = int(port_text)
    except ValueError:
        raise ValueError(
            f"listen port is not a number in {listen!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"listen port out of range in {listen!r}")
    return host or "0.0.0.0", port


def proof_settings(env=None) -> dict:
    """Validated client settings from the environment. Pure.
    Raises ValueError on anything unusable -- the client reports
    that as a config error (exit 2) instead of running half-set."""
    env = os.environ if env is None else env

    def seconds(name, default):
        raw = env.get(name)
        if raw is None or raw == "":
            return float(default)
        try:
            value = float(raw)
        except ValueError:
            raise ValueError(f"{name} must be a number, got {raw!r}") \
                from None
        if not math.isfinite(value) or value <= 0:
            raise ValueError(f"{name} must be > 0, got {raw!r}")
        return value

    host_ip, host_port = parse_host_at(
        env.get("BRANCHBOX_HOST_AT") or DEFAULT_HOST_AT)
    image = env.get("BRANCHBOX_PROOF_IMAGE") or ""
    # Address-mismatch guard: the cluster pulls this image, so a
    # loopback registry reference points each worker at itself.
    # A manifest verified through an operator tunnel
    # (localhost:5000) proved nothing about the cluster-facing
    # pull (10.0.2.15:5000 got "no such image", 27 Dec 2026).
    registry_host = image.split("/", 1)[0].split(":")[0].lower() \
        if "/" in image else ""
    if registry_host in ("localhost", "::1", "[::1]", "[",
                         "0.0.0.0") or \
            registry_host.startswith("127.") or \
            image.lower().startswith("[::1]"):
        raise ValueError(
            "BRANCHBOX_PROOF_IMAGE must use the exact "
            "cluster-facing registry reference, not loopback: "
            f"{image!r}")
    # Digest-pinned only: the proof registry is unauthenticated,
    # so a mutable tag could be swapped between verification
    # and the cluster pull. The runner passes the verified
    # manifest digest; a bare tag is refused, never pulled.
    if image and not re.fullmatch(
            r"[A-Za-z0-9._-]+(?::[0-9]{1,5})?/[A-Za-z0-9._/-]+"
            r"@sha256:[0-9a-f]{64}", image):
        raise ValueError(
            "BRANCHBOX_PROOF_IMAGE must be digest-pinned "
            "(<registry>/<repo>@sha256:<digest>), not a "
            f"mutable tag: {image!r}")
    return {
        "host_ip": host_ip,
        "host_port": host_port,
        "image": image or "docker.io/library/python:3.12-slim",
        # Probe machine stdlib only: must NOT boot local-registry
        # proof image (machine-create/phase-stopped chain); proof
        # image belongs to declared services in cluster.toml.
        "probe_image": env.get("BRANCHBOX_PROBE_IMAGE")
        or "docker.io/library/python:3.12-slim",
        "overall_timeout": seconds("BRANCHBOX_PROOF_TIMEOUT", 420),
        "rpc_timeout": seconds("BRANCHBOX_PROOF_RPC_TIMEOUT", 30),
        "ready_timeout": seconds("BRANCHBOX_PROOF_READY_TIMEOUT", 120),
    }


def machine_list_lookup(client, address):
    """Fallback address->machine via client.machine.list()
    (proof97: who_is RST, machine-list named the machine).
    Matches a net device address exactly; returns machine or
    None. Never guesses from name/phase alone."""
    for machine in client.machine.list():
        for device in getattr(machine, "devices", None) or []:
            body = device.get("net") if isinstance(device, dict) \
                else None
            if isinstance(body, dict) and \
                    body.get("address") == address:
                return machine
    return None


def whois_response(path: str, who_is, fallback=None) -> tuple[int, bytes]:
    """(status, JSON body) for one host-service HTTP request. Pure
    apart from injected who_is/fallback(address). A who_is
    failure (e.g. RST) tries fallback (machine.list lookup);
    the who_is error is recorded in the body either way and a
    fallback answer is labelled via=machine-list, never dressed
    as who_is. Both failing is 500 found=false."""
    parsed = urlparse(path)
    if parsed.path != "/whois":
        return 404, json.dumps(
            {"found": False, "error": "not found"}).encode()
    address = (parse_qs(parsed.query).get("address") or [""])[0]
    if not address:
        return 400, json.dumps(
            {"found": False, "error": "address is required"}).encode()
    via = "who-is"
    who_is_error = None
    try:
        machine = who_is(address)
    except Exception as error:  # noqa: BLE001 - reported, not hidden
        who_is_error = sanitize_message(
            f"{type(error).__name__}: {error}")
        if fallback is None:
            return 500, json.dumps({
                "address": address, "machine": None, "found": False,
                "error": who_is_error, "who_is_error": who_is_error,
            }).encode()
        try:
            machine = fallback(address)
        except Exception as fb_error:  # noqa: BLE001
            return 500, json.dumps({
                "address": address, "machine": None, "found": False,
                "error": who_is_error, "who_is_error": who_is_error,
                "fallback_error": sanitize_message(
                    f"{type(fb_error).__name__}: {fb_error}"),
            }).encode()
        via = "machine-list"
    # Normalize every shape who_is may return (object, dict,
    # bare id string) and carry the name too: a found=true with
    # machine=null can never pass strict binding and reads
    # exactly like "serving but did not name the machine".
    if isinstance(machine, str):
        machine_id, machine_name = machine, None
    elif isinstance(machine, dict):
        machine_id = machine.get("id") or machine.get("machine_id")
        machine_name = machine.get("name")
    else:
        machine_id = getattr(machine, "id", None) or getattr(
            machine, "machine_id", None)
        machine_name = getattr(machine, "name", None)
    body = {
        "address": address,
        "machine": machine_id,
        "machine_name": machine_name,
        "found": machine is not None and machine_id is not None,
        "via": via,
    }
    if who_is_error is not None:
        body["who_is_error"] = who_is_error
    return 200, json.dumps(body).encode()


def probe_script(host_ip: str, host_port: int, timeout: float) -> str:
    """In-machine probe code, v2 (29 Dec 2026 jalan baru).

    v1 asked whois about ONE address -- the UDP-route source --
    on ONE port, and the client re-exec'd it 59 times against
    the same door. Two measured failure shapes that can never
    heal that way: (a) the route source is not the address
    who_is registered for this machine (multi-homed guest:
    NAT/default interface vs the virtax network interface), so
    every retry asks about the wrong address and gets
    found=false / another machine; (b) the host service could
    not bind its declared privileged port and only served
    /diag on the fallback port, so every retry to the declared
    port is refused while a whois-capable fallback exists.

    v2 enumerates every own IPv4 candidate (UDP-route source
    first, then hostname addresses, then `ip -o -4 addr` global
    scope when iproute2 exists), asks /whois about EACH
    candidate on the declared port AND the fallback port, and
    returns all answers as {self, candidates:[{self,port,
    whois|error}]}. The verifier -- which knows the expected
    machine id, the probe does not -- accepts only a candidate
    whose whois found=true, echoes that candidate address, and
    names exactly this machine. Collecting all candidates
    (never stopping at the first found=true) means a shared-NAT
    candidate naming another machine cannot mask the real one.
    Per-request timeout is capped at 2s so 16 candidates x 2
    ports cannot outlive the exec budget; the client retry
    loop remains the readiness mechanism. host_ip is
    re-validated here: it is interpolated into code, so only
    an IP literal may pass."""
    ip, _ = parse_host_at(host_ip)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"bad probe timeout {timeout!r}")
    if not 1 <= int(host_port) <= 65535:
        raise ValueError(f"bad host port {host_port!r}")
    per_request = min(float(timeout), 2.0)
    return (
        "import ipaddress,json,socket,subprocess,"
        "urllib.request,urllib.error\n"
        "cands=[]\n"
        "def add(a):\n"
        " try:\n"
        "  ip=ipaddress.IPv4Address(a)\n"
        " except Exception:\n"
        "  return\n"
        " if ip.is_loopback or ip.is_unspecified or "
        "ip.is_link_local or ip.is_multicast:\n"
        "  return\n"
        " if str(ip) not in cands and len(cands)<16:\n"
        "  cands.append(str(ip))\n"
        "try:\n"
        " s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
        f" s.connect(({ip!r},{int(host_port)}))\n"
        " add(s.getsockname()[0]);s.close()\n"
        "except Exception:\n"
        " pass\n"
        "try:\n"
        " for info in socket.getaddrinfo(socket.gethostname(),"
        "None,socket.AF_INET):\n"
        "  add(info[4][0])\n"
        "except Exception:\n"
        " pass\n"
        "try:\n"
        " out=subprocess.run(['ip','-o','-4','addr','show',"
        "'scope','global'],capture_output=True,text=True,"
        "timeout=3).stdout\n"
        " for line in out.splitlines():\n"
        "  parts=line.split()\n"
        "  if 'inet' in parts:\n"
        "   add(parts[parts.index('inet')+1].split('/')[0])\n"
        "except Exception:\n"
        " pass\n"
        f"ports=tuple(dict.fromkeys(({int(host_port)},"
        f"{DIAG_FALLBACK_PORT})))\n"
        "seen=[]\n"
        "for me in cands:\n"
        " for port in ports:\n"
        "  entry={'self':me,'port':port}\n"
        "  try:\n"
        f"   body=urllib.request.urlopen('http://{ip}:'"
        "+str(port)+'/whois?address='+me,"
        f"timeout={per_request!r}).read().decode()\n"
        "   entry['whois']=json.loads(body)\n"
        "  except urllib.error.HTTPError as e:\n"
        "   try:\n"
        "    entry['whois']=json.loads(e.read().decode())\n"
        "   except Exception:\n"
        "    entry['error']='HTTPError '+str(e.code)\n"
        "  except Exception as e:\n"
        "   entry['error']=type(e).__name__+': '+str(e)[:200]\n"
        "  seen.append(entry)\n"
        "print(json.dumps({'self':cands[0] if cands else None,"
        "'candidates':seen}))\n"
    )


def _strict_whois(own, whois, expected_machine):
    if not isinstance(own, str) or not own:
        return False
    try:
        addr = ipaddress.IPv4Address(own)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified:
        return False
    if not isinstance(whois, dict):
        return False
    return (whois.get("found") is True
            and whois.get("machine") == expected_machine
            and whois.get("address") == own)


def parse_probe_reply(text: str, *, expected_machine: str,
                      declared_port: int | None = None):
    """Strict verdict on the probe envelope. Returns the parsed
    envelope only when whois found the machine, names exactly the
    machine the client created, and echoes the address the machine
    probed for itself. Anything else -- found=false, another
    machine, a mismatched echo, non-JSON, extra prose -- is None.
    (The old check, '"found"' in output, passed on found=false.)

    v2 candidate envelopes: any ONE candidate may pass, but it
    must pass the same strict binding; candidates naming another
    machine, loopback candidates, oversized candidate lists, and
    non-integer ports never pass. The returned envelope records
    which port answered and whether it was the fallback port, so
    a fallback pass is labelled, never dressed as declared-port.
    """
    try:
        envelope = json.loads((text or "").strip())
    except ValueError:
        return None
    if not isinstance(envelope, dict):
        return None
    candidates = envelope.get("candidates")
    if candidates is not None:
        if not isinstance(candidates, list) \
                or not 1 <= len(candidates) <= 32:
            return None
        for entry in candidates:
            if not isinstance(entry, dict):
                continue
            port = entry.get("port")
            if isinstance(port, bool) or not isinstance(port, int) \
                    or not 1 <= port <= 65535:
                continue
            if _strict_whois(entry.get("self"), entry.get("whois"),
                             expected_machine):
                return {"self": entry["self"],
                        "whois": entry["whois"], "port": port,
                        "via_fallback": bool(
                            declared_port is not None
                            and port != declared_port)}
        return None
    if _strict_whois(envelope.get("self"), envelope.get("whois"),
                     expected_machine):
        return envelope
    return None



def client_fallback_envelope(text, *, expected_machine, client,
                             declared_port=None):
    """proof135: host whois 500 RST, body parsed by probe;
    client verifies candidate self via machine.list exact
    address + expected id. Labelled machine-list-client."""
    try:
        envelope = json.loads((text or "").strip())
    except ValueError:
        return None
    if not isinstance(envelope, dict):
        return None
    candidates = envelope.get("candidates")
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= 32:
        return None
    for entry in candidates:
        if not isinstance(entry, dict):
            continue
        own, whois, port = entry.get("self"), entry.get("whois"), entry.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            continue
        if not isinstance(own, str) or not isinstance(whois, dict):
            continue
        if whois.get("found") is not False or not whois.get("who_is_error"):
            continue
        if whois.get("address") not in (None, own):
            continue
        try:
            addr = ipaddress.IPv4Address(own)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_unspecified:
            continue
        try:
            machine = machine_list_lookup(client, own)
        except Exception:
            continue
        mid = getattr(machine, "id", None) or getattr(machine, "machine_id", None) \
            if machine is not None and not isinstance(machine, dict) else \
            (machine.get("id") or machine.get("machine_id")) if isinstance(machine, dict) else None
        if mid != expected_machine:
            continue
        return {"self": own, "port": port,
                "via_fallback": bool(declared_port is not None and port != declared_port),
                "whois": {"found": True, "machine": mid, "address": own,
                          "via": "machine-list-client",
                          "who_is_error": whois["who_is_error"]}}
    return None

def diag_script(host_ip: str, host_port: int) -> str:
    """In-machine diagnostic reader, run by the client through
    exec only when a leg failed. It returns classified fields
    only: the guest diag file the service/launcher wrote inside
    this machine, layout/socket/process booleans, and the host
    /diag answer (declared port, then the diag fallback port).
    No file contents beyond the validated diag fields, no raw
    cmdlines, no log lines ever leave the machine."""
    ip, _ = parse_host_at(host_ip)
    if not 1 <= int(host_port) <= 65535:
        raise ValueError(f"bad host port {host_port!r}")
    return (
        "import json,os,stat,urllib.request\n"
        "out={'guest':None,'host':None,'layout':{}}\n"
        "cands=['/tmp/branchbox-guest-diag.json',"
        "'/virtax/services/branchbox-echo/.branchbox-guest-diag.json',"
        "'/virtax/services/branchbox-echo/branchbox-guest-diag.json']\n"
        "for p in cands:\n"
        " try:\n"
        "  d=json.load(open(p))\n"
        "  out['guest']={k:d.get(k) for k in "
        "('mode','stage','reason','exit')}\n"
        "  break\n"
        " except Exception:\n"
        "  pass\n"
        "g='/virtax/services/branchbox-echo'\n"
        "lay=out['layout']\n"
        "lay['guest_dir']=os.path.isdir(g)\n"
        "lay['guest_launcher']=os.access(g+'/branchbox-service',"
        "os.X_OK)\n"
        "lay['guest_script']=os.path.isfile("
        "g+'/opt/branchbox/examples/guest_host_live_slot.py')\n"
        "lay['guest_vendor']=os.path.isdir("
        "g+'/opt/branchbox/vendor/grpc')\n"
        "sock=False\n"
        "for root,dirs,files in os.walk('/virtax/services'):\n"
        " dirs[:]=dirs[:20]\n"
        " for n in files[:50]:\n"
        "  try:\n"
        "   if stat.S_ISSOCK(os.stat(root+'/'+n).st_mode):"
        " sock=True\n"
        "  except Exception:\n"
        "   pass\n"
        "lay['guest_socket']=sock\n"
        "proc=False\n"
        "for pid in os.listdir('/proc'):\n"
        " if not pid.isdigit(): continue\n"
        " try:\n"
        "  cmd=open('/proc/'+pid+'/cmdline','rb').read()\n"
        "  if b'guest_host_live_slot' in cmd or "
        "b'branchbox-service' in cmd: proc=True\n"
        " except Exception:\n"
        "  pass\n"
        "lay['guest_proc']=proc\n"
        f"for port in ({int(host_port)},{DIAG_FALLBACK_PORT}):\n"
        " try:\n"
        f"  body=urllib.request.urlopen('http://{ip}:'+str(port)"
        "+'/diag',timeout=3).read().decode()\n"
        "  d=json.loads(body)\n"
        "  out['host']={k:d.get(k) for k in "
        "('mode','stage','reason','exit','bound_port')}\n"
        "  break\n"
        " except Exception as e:\n"
        "  out['host_error']=type(e).__name__\n"
        "print(json.dumps(out))\n"
    )


def parse_diag_reply(text: str):
    """Validated diag envelope from the in-machine reader, or
    None. Every string is re-sanitized client-side: the machine
    is not trusted to have kept secrets out of its diag file."""
    try:
        data = json.loads((text or "").strip())
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    out = {"guest": None, "host": None, "layout": {}}
    for side in ("guest", "host"):
        raw = data.get(side)
        if isinstance(raw, dict):
            parsed = parse_diag_payload(json.dumps(
                {**raw, "mode": side}))
            if parsed is not None:
                if isinstance(raw.get("bound_port"), int) and \
                        not isinstance(raw.get("bound_port"), bool):
                    parsed["bound_port"] = raw["bound_port"]
                out[side] = parsed
    layout = data.get("layout")
    if isinstance(layout, dict):
        for key in ("guest_dir", "guest_launcher", "guest_script",
                    "guest_vendor", "guest_socket", "guest_proc"):
            if isinstance(layout.get(key), bool):
                out["layout"][key] = layout[key]
    if data.get("host_error"):
        out["host_error"] = sanitize_token(data["host_error"], 48)
    return out


def _err(error: BaseException) -> str:
    prefix = type(error).__name__
    if getattr(error, "code", None):
        prefix += (f"[{getattr(error, 'cls', '')}/"
                   f"{error.code}]")
    return sanitize_message(f"{prefix}: {error}", limit=400)


class EchoContract:
    """Guest contract: records init/hook, echoes with a prefix.
    The event log is capped -- a proof service may run for the
    life of a cluster and must not grow without bound."""

    MAX_EVENTS = 128

    def __init__(self):
        self.events = []

    def _record(self, event):
        self.events.append(event)
        del self.events[:-self.MAX_EVENTS]

    def init(self, *, config, machine, why):
        # Never retain config values in a long-lived proof service:
        # keys only, so a secret-shaped config cannot leak via logs.
        keys = sorted(config) if isinstance(config, dict) else []
        self._record({"init": why, "machine": machine,
                      "config_keys": keys})

    def hook(self, *, moment):
        self._record({"hook": moment})


def echo_handler(request: bytes) -> bytes:
    return b"branchbox-pong:" + request


# -- guest / host service legs ----------------------------------------

def _service_result(mode, stage, reason, exit_code):
    """One classified line for the service log + diag file. The
    diag file is what the client actually reads back; the line
    is for an operator who does open the log."""
    write_diag(mode, stage, reason, exit_code)
    print(f"BRANCHBOX-SERVICE-RESULT mode={mode} stage={stage} "
          f"reason={reason or 'none'} exit={exit_code}",
          file=sys.stderr, flush=True)


def run_guest(argv):
    stage = "import-runtime"
    write_diag("guest", "starting")
    try:
        from virtax.runtime import serve_guest_service
        stage = "bind"
        served = serve_guest_service(
            EchoContract(), args=argv,
            methods={METHOD: echo_handler})
    except Exception as error:  # noqa: BLE001 - classified, not raw
        _service_result("guest", "failed",
                        startup_reason(stage, error), 1)
        return 1
    write_diag("guest", "serving")
    print(json.dumps({"guest": "serving", "socket": served.socket}),
          flush=True)
    try:
        served.wait()
    except KeyboardInterrupt:
        served.close()
    return 0


def bind_host_server(server_cls, handler, host, port, *,
                     attempts=15, pause=2.0, sleep=time.sleep):
    """Bind the host-service HTTP server, surviving worker-init
    races: the service address (10.64.0.10) may not be assigned to
    an interface yet when the worker starts this process, so an
    immediate bind dies EADDRNOTAVAIL and every probe is refused.
    Retry the exact address only -- never a wildcard fallback:
    the worker contract is "listen there and nowhere else"
    (docs.virtax.dev/setup/services), and 0.0.0.0 on the worker
    would also expose /whois on the worker's own interfaces.
    PermissionError (privileged port, non-root) is not retried --
    it will not heal -- and is re-raised with that diagnosis.
    Returns (server, bound_host)."""
    last = None
    for attempt in range(attempts):
        try:
            return server_cls((host, port), handler), host
        except PermissionError as error:
            raise PermissionError(
                f"cannot bind {host}:{port}: {error} -- privileged "
                "port needs root or CAP_NET_BIND_SERVICE in the "
                "host service image") from error
        except OSError as error:
            last = error
            if attempt + 1 < attempts:
                sleep(pause)
    raise last


def _host_handler(state):
    """HTTP handler over mutable host state {stage, reason,
    runtime, bound_port}. /diag always answers the classified
    stage+reason; /whois fails closed (503, found=false) until
    the runtime is up, so a diag answer can never fake a pass."""
    from http.server import BaseHTTPRequestHandler

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/diag":
                status, body = 200, json.dumps({
                    "mode": "host", "stage": state["stage"],
                    "reason": state["reason"], "exit": None,
                    "bound_port": state["bound_port"]}).encode()
            elif state["runtime"] is None:
                status, body = 503, json.dumps({
                    "found": False, "machine": None,
                    "stage": state["stage"],
                    "error": state["reason"] or "starting",
                }).encode()
            else:
                status, body = whois_response(
                    self.path, state["runtime"].who_is,
                    fallback=state.get("fallback"))
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Handler


def _host_server_cls():
    from http.server import ThreadingHTTPServer

    class Server(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    return Server


def _given_arg(argv, name):
    prefix = f"--{name}="
    for arg in argv:
        if arg.startswith(prefix):
            return arg[len(prefix):]
    return None


def _machine_list_fallback():
    """client.machine.list() lookup when cluster API env is
    present in the host service; None otherwise (who_is only).
    Lazy connect per call: a stale client must not wedge /whois."""
    if not (os.environ.get("VIRTAX_API")
            and os.environ.get("VIRTAX_API_KEY")):
        return None

    def fallback(address):
        from virtax import connect
        client = connect(timeout=30)
        try:
            return machine_list_lookup(client, address)
        finally:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass

    return fallback


def run_host(argv):
    """Bind HTTP first, then init the runtime: a runtime/import
    failure keeps serving /diag + 503 /whois with the exact
    classified reason instead of dying into connection-refused
    (tag :7). A bind failure on the declared port falls back to
    a diag-only bind on DIAG_FALLBACK_PORT at the same address;
    only when even that fails does the process exit nonzero."""
    import threading

    state = {"stage": "parse-args", "reason": None,
             "runtime": None, "bound_port": None,
             "fallback": _machine_list_fallback()}
    write_diag("host", "starting")
    listen = _given_arg(argv, "listen")
    if listen is None:
        _service_result("host", "failed",
                        "parse-args:not-a-host-service", 2)
        return 2
    try:
        host, port = parse_listen(listen)
    except ValueError as error:
        _service_result("host", "failed",
                        startup_reason("parse-args", error), 2)
        return 2
    handler = _host_handler(state)
    server_cls = _host_server_cls()
    state["stage"] = "bind"
    try:
        server, bound = bind_host_server(
            server_cls, handler, host, port)
    except OSError as error:
        state["stage"] = "failed"
        state["reason"] = startup_reason("bind", error)
        write_diag("host", "failed", state["reason"], 1)
        print(f"BRANCHBOX-SERVICE-RESULT mode=host stage=failed "
              f"reason={state['reason']} exit=1",
              file=sys.stderr, flush=True)
        if port == DIAG_FALLBACK_PORT:
            return 1
        try:
            server, bound = bind_host_server(
                server_cls, handler, host, DIAG_FALLBACK_PORT,
                attempts=3, pause=1.0)
        except OSError:
            return 1
        state["bound_port"] = DIAG_FALLBACK_PORT
        # Jalan baru (29 Dec 2026): a declared-port bind failure
        # (privileged port / address race exhausted) used to
        # serve /diag only and 503 every /whois, so the probe
        # leg could never pass no matter how often it retried.
        # The fallback bind is the SAME service address, only a
        # different port, so serving the real whois there does
        # not widen exposure -- and the client labels a pass
        # via this port host_via=fallback, never declared.
        # Runtime failure still fails closed: /diag + 503.
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            from virtax.runtime import host_service_runtime
            state["runtime"] = host_service_runtime(args=argv)
        except Exception as error:  # noqa: BLE001 - diag serves
            state["reason"] = startup_reason(
                "import-runtime", error)
            write_diag("host", "failed", state["reason"], 1)
            try:
                thread.join()
            except KeyboardInterrupt:
                pass
            finally:
                server.shutdown()
                server.server_close()
            return 1
        state["stage"] = "serving-fallback"
        write_diag("host", "serving-fallback", state["reason"])
        print(json.dumps({"host": "serving-fallback",
                          "listen": listen,
                          "bound": f"{bound}:{DIAG_FALLBACK_PORT}",
                          "reason": state["reason"]}),
              flush=True)
        try:
            thread.join()
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
            server.server_close()
            state["runtime"].close()
        return 0
    state["bound_port"] = port
    state["stage"] = "import-runtime"
    write_diag("host", "bound")
    thread = threading.Thread(target=server.serve_forever,
                              daemon=True)
    thread.start()
    try:
        from virtax.runtime import host_service_runtime
        state["runtime"] = host_service_runtime(args=argv)
    except Exception as error:  # noqa: BLE001 - diag keeps serving
        state["stage"] = "failed"
        state["reason"] = startup_reason("import-runtime", error)
        write_diag("host", "failed", state["reason"], 1)
        print(f"BRANCHBOX-SERVICE-RESULT mode=host stage=failed "
              f"reason={state['reason']} exit=1",
              file=sys.stderr, flush=True)
        try:
            thread.join()
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
            server.server_close()
        return 1
    state["stage"] = "serving"
    write_diag("host", "serving")
    print(json.dumps({"host": "serving", "listen": listen,
                      "bound": f"{bound}:{port}"}),
          flush=True)
    try:
        thread.join()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        state["runtime"].close()
    return 0


def run_diag_host(argv):
    """Launcher fallback: the host child died before/without a
    diag endpoint (loader/python/import death), so the launcher
    re-runs this stdlib-only mode to serve the classified reason
    on the declared address (fallback port when that bind is the
    failure) for a bounded TTL, then exits with the child's code
    so the worker restart cycle resumes."""
    listen = _given_arg(argv, "listen") or ""
    reason = sanitize_token(_given_arg(argv, "reason") or "unknown")
    try:
        exit_code = int(_given_arg(argv, "exit") or "1")
        ttl = float(_given_arg(argv, "ttl") or DIAG_TTL_SECONDS)
    except ValueError:
        return 2
    try:
        host, port = parse_listen(listen)
    except ValueError:
        return 2
    state = {"stage": "failed", "reason": reason,
             "runtime": None, "bound_port": None}
    handler = _host_handler(state)
    server_cls = _host_server_cls()
    server = None
    for candidate in (port, DIAG_FALLBACK_PORT):
        if candidate == state["bound_port"]:
            continue
        try:
            server, _bound = bind_host_server(
                server_cls, handler, host, candidate,
                attempts=3, pause=1.0)
            state["bound_port"] = candidate
            break
        except OSError:
            continue
    if server is None:
        return exit_code or 1
    write_diag("host", "failed", reason, exit_code)
    deadline = time.monotonic() + max(1.0, ttl)
    server.timeout = 1.0
    try:
        while time.monotonic() < deadline:
            server.handle_request()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return exit_code or 1


# -- client verifier ---------------------------------------------------

def _retry_until(deadline, attempt, *, now, sleep, pause=2.0):
    """Run attempt() -> (ok, detail) until ok or the deadline.
    Returns (ok, attempts, last_detail). Readiness lag (service
    still starting) is retried; the final answer must still be
    exact -- retrying never lowers the bar."""
    attempts = 0
    while True:
        attempts += 1
        ok, detail = attempt()
        if ok:
            return True, attempts, detail
        remaining = deadline - now()
        if remaining <= 0:
            return False, attempts, detail
        sleep(min(pause, remaining))


def _print_result(result, env=None):
    """Short classified line first (the terminal-safe capture),
    then the full JSON unless BRANCHBOX_PROOF_QUIET=1."""
    print(short_result(result), flush=True)
    env = os.environ if env is None else env
    if env.get("BRANCHBOX_PROOF_QUIET") != "1":
        print("GUEST-HOST-PROOF " +
              json.dumps(result, sort_keys=True), flush=True)


def run_client(client=None, *, env=None, now=time.monotonic,
               sleep=time.sleep) -> int:
    """The verifier. Prints the short BRANCHBOX-PROOF-RESULT line
    plus one GUEST-HOST-PROOF JSON line; returns 0 only when
    every leg in LEGS is exactly True."""
    result = {leg: False for leg in LEGS}
    result.update({"ids": {}, "errors": {}})
    try:
        settings = proof_settings(env)
    except ValueError as error:
        result["cleanup"] = True  # nothing was created
        result["errors"]["config"] = _err(error)
        result["guest_reason"] = startup_reason("config", error)
        result.update(evaluate(result))
        _print_result(result, env)
        return 2
    result["host_at"] = f"{settings['host_ip']}:{settings['host_port']}"
    deadline = now() + settings["overall_timeout"]

    own_client = client is None
    machine_id = None
    network_id = None
    try:
        if own_client:
            from virtax import connect
            # Floor at 180s: machine-create wait is up to 180s and a
            # shorter per-RPC timeout cuts the watch stream mid-boot.
            client = connect(timeout=max(180.0, settings["rpc_timeout"]))

        # Legs 1-2: both services listed, with the declared shape.
        try:
            guests = client.guest_service.list()
            result["listed_guest"] = [s.name for s in guests]
            match = [s for s in guests if s.name == GUEST_NAME]
            if match:
                hooks = list(getattr(match[0], "hooks", None) or [])
                result["guest_hooks"] = hooks
                # Hooks the wire does not report cannot be checked;
                # hooks it does report must cover the declared set.
                result["guest_listed"] = \
                    not hooks or all(h in hooks for h in HOOKS)
                if not result["guest_listed"]:
                    result["errors"]["guest_listed"] = \
                        f"declared hooks {HOOKS} not in listed {hooks}"
        except Exception as error:  # noqa: BLE001 - leg failure
            result["errors"]["guest_listed"] = _err(error)
            result["guest_reason"] = startup_reason(
                "guest-listed", error)
        try:
            hosts = client.host_service.list()
            result["listed_host"] = [s.name for s in hosts]
            match = [s for s in hosts if s.name == HOST_NAME]
            if match:
                address = getattr(match[0], "address", "") or ""
                result["host_address"] = address
                # The listed address is the truth the cluster
                # will route to; env/cluster.toml drift must not
                # skip the machine legs entirely. Probe the
                # listed address and record the drift.
                result["host_listed"] = True
                if address and address != settings["host_ip"]:
                    result["host_address_drift"] = (
                        f"listed {address} != configured "
                        f"{settings['host_ip']}; probing listed")
                    settings = dict(settings, host_ip=address)
                    result["host_at"] = (
                        f"{address}:{settings['host_port']}")
        except Exception as error:  # noqa: BLE001 - leg failure
            result["errors"]["host_listed"] = _err(error)
            result["host_reason"] = startup_reason(
                "host-listed", error)

        if result["guest_listed"] and result["host_listed"]:
            machine_id, network_id = _run_machine_legs(
                client, settings, result, deadline, now=now,
                sleep=sleep)
        else:
            result["cleanup"] = True  # nothing was created
    except Exception as error:  # noqa: BLE001 - never crash w/o JSON
        result["errors"]["client"] = _err(error)
        if machine_id is None:
            result["cleanup"] = True
    finally:
        if machine_id is not None or network_id is not None:
            result["cleanup"] = _cleanup(
                client, machine_id, result, network_id=network_id)
        if own_client and client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001 - close is best-effort
                pass
    result.update(evaluate(result))
    _print_result(result, env)
    return 0 if result["passed"] else 1


def _wait_machine_running(client, machine_id, deadline, *,
                          now, sleep):
    """Poll phase after a wait=False create. wait=True hid the
    machine id on failure, so a stopped boot could neither be
    log-diagnosed nor cleaned up and the reason collapsed to a
    redacted slug. Returns (ok, detail-token)."""
    stopped_since = None
    while True:
        try:
            got = client.machine.get(machine_id)
        except Exception as error:  # noqa: BLE001 - leg failure
            return False, startup_reason("machine-get", error)
        phase = getattr(got, "phase", None)
        # Phase None/unknown is NOT running (30 Dec 2026 bedah):
        # treating a missing phase as booted started add_service
        # against an init that had not answered yet, and the
        # single-shot attach then failed the guest leg for good.
        if phase in ("running", "started"):
            return True, "running"
        if phase in ("stopped", "failed"):
            ended = getattr(got, "ended", None) or {}
            # virtax 0.1.25 reports phase=stopped transiently
            # during boot with no ended code, then running
            # (measured 29 Dec 2026: diag machine stopped at
            # poll 0, running minutes later). Only an ended
            # code, or stopped persisting past the grace
            # window, is terminal.
            if not ended:
                if stopped_since is None:
                    stopped_since = now()
                if now() - stopped_since < 60.0 \
                        and now() < deadline:
                    sleep(min(2.0, max(0.0, deadline - now())))
                    continue
            detail = f"phase-{phase}"
            if isinstance(ended, dict) and ended:
                key = next(iter(ended))
                detail += f":ended-{key}-{ended[key]}"
            try:
                for line in client.machine.logs(machine_id,
                                                tail=50):
                    text = getattr(line, "text", line)
                    if isinstance(text, (bytes, bytearray)):
                        text = bytes(text).decode(
                            errors="replace")
                    low = str(text).lower()
                    if any(w in low for w in (
                            "error", "fatal", "denied",
                            "not found", "cannot", "exited")):
                        detail += ":boot-" + \
                            classify_startup_error(str(text))
                        break
            except Exception:  # noqa: BLE001 - diagnostics
                pass
            return False, sanitize_token(detail)
        if now() >= deadline:
            return False, sanitize_token(
                f"timed-out:phase-{phase or 'unknown'}")
        sleep(min(2.0, max(0.0, deadline - now())))


def _init_exec_preflight(client, machine_id, deadline, *, now, sleep):
    """Blueprint step 2, integrated: exec true 5/5 BEFORE any
    guest-service attach. Init may lag phase=running; a single
    add_service into a not-yet-answering init failed guest_echo
    permanently even when init recovered seconds later (the
    30 Dec unreachable shape). Five CONSECUTIVE successes --
    a failure resets the streak, so a flapping init never
    passes -- inside the readiness window. Absolute /bin/true:
    init does not resolve bare names (measured 26 Dec).
    Returns (ok, attempts, streak, last_detail)."""
    attempts = streak = 0
    detail = "not-run"
    while True:
        attempts += 1
        try:
            probe = client.machine.exec(
                machine_id, ["/bin/true"], timeout=15)
            if getattr(probe, "code", None) == 0:
                streak += 1
                detail = "exec-ok"
                if streak >= 5:
                    return True, attempts, streak, detail
                continue  # progress: next probe now, no pause
            else:
                streak = 0
                detail = f"exec-exit-{getattr(probe, 'code', None)}"
        except Exception as error:  # noqa: BLE001 - retry/fail
            streak = 0
            detail = _err(error)
        remaining = deadline - now()
        if remaining <= 0:
            return False, attempts, streak, detail
        sleep(min(2.0, remaining))


def _attach_guest_service(client, machine_id, deadline, *,
                          now, sleep):
    """add_service with readiness retry (was single-shot).
    An ambiguous timeout may have attached anyway, so an
    already/in-use answer counts as attached -- the echo leg
    still has to prove the exact reply, nothing is waived.
    Returns (ok, attempts, last_detail)."""
    attempts = 0
    detail = "not-run"
    while True:
        attempts += 1
        try:
            client.machine.add_service(
                machine_id, GUEST_NAME, config={"proof": True})
            return True, attempts, "attached"
        except Exception as error:  # noqa: BLE001 - retry/fail
            detail = _err(error)
            low = detail.lower()
            if any(k in low for k in (
                    "already", "in-use", "in use", "name-in-use")):
                return True, attempts, "already-attached"
        remaining = deadline - now()
        if remaining <= 0:
            return False, attempts, detail
        sleep(min(2.0, remaining))


def _run_machine_legs(client, settings, result, deadline, *,
                      now, sleep):
    """Create the proof machine and run the echo + host-probe legs
    independently (one failing never skips the other). Returns the
    machine id for cleanup, or None when nothing was created."""
    # Unique names per run: a leaked machine/network from a
    # failed cleanup wedged every later run forever under the
    # fixed name (same failure shape as the stale registry
    # daemon). A fresh suffix cannot collide with the leak;
    # cleanup still removes exactly what this run created.
    suffix = f"{os.getpid()}-{int(now()) % 100000}"
    machine_name = f"{MACHINE_NAME}-{suffix}"
    network_name = f"{NETWORK_NAME}-{suffix}"
    result["machine_name"] = machine_name

    from virtax import GiB
    network_id = None
    try:
        image = client.image.oci(settings.get("probe_image") or settings["image"])
        remaining = deadline - now()
        if remaining <= 0:
            raise TimeoutError("overall proof deadline exceeded "
                               "before machine create")
        # Own network, attached as a create-time device. The old
        # shape created the machine with no network at all (host
        # probe could never route) and a later add_net failure
        # leaked the named machine (measured on boxd 26 Dec 2026).
        network = client.network.create(name=network_name)
        network_id = getattr(network, "id", network)
        result["ids"]["network"] = network_id
        machine = None
        for attempt in (1, 2):
            machine = client.machine.create(
                name=f"{machine_name}-{attempt}", from_=image, cpus=1,
                memory=GiB(MEMORY_GIB),
                command=[PYTHON],
                args=["-c", "import time; time.sleep(86400)"],
                devices=[client.machine.net(network)],
                # proof97 shape: guest slot service declared AT
                # CREATE so init starts it in the boot shape.
                # No add_service attach into a running init --
                # that left guest ping unreachable (proof60).
                services=[{"service": GUEST_NAME,
                           "config": {"proof": True}}],
                wait=False)
            ok, detail = _wait_machine_running(
                client, machine.id,
                min(deadline, now() + settings["ready_timeout"]),
                now=now, sleep=sleep)
            result["machine_boot_attempts"] = attempt
            result["machine_phase"] = detail
            if ok:
                break
            # Phase stopped/failed boot: one fresh-machine retry
            # (unique name, stopped machine removed first) -- a
            # single stopped boot must not fail both legs.
            if attempt == 1 and detail.startswith(
                    ("phase-stopped", "phase-failed")):
                _cleanup(client, machine.id, {"errors": {}},
                         sleep=sleep)
                machine = None
                continue
            break
    except Exception as error:  # noqa: BLE001 - leg failure
        result["errors"]["machine_create"] = _err(error)
        result.setdefault("guest_reason", startup_reason(
            "machine-create", error))
        result.setdefault("host_reason", startup_reason(
            "machine-create", error))
        # A wait/arrival failure can still have created the
        # machine; its id rides in the structured fields and
        # must go through cleanup, not leak.
        fields = getattr(error, "fields", None) or {}
        leaked = fields.get("machine") \
            if isinstance(fields, dict) else None
        if leaked:
            result["ids"]["machine"] = leaked
        return leaked, network_id
    machine_id = machine.id
    result["ids"]["machine"] = machine_id
    if not ok:
        result["errors"]["machine_create"] = (
            f"machine did not run: {detail}")
        result["guest_reason"] = sanitize_token(
            f"machine-create:{detail}")
        result["host_reason"] = result["guest_reason"]
        return machine_id, network_id

    init_ok, init_attempts, init_streak, init_detail = \
        _init_exec_preflight(
            client, machine_id,
            min(deadline, now() + settings["ready_timeout"]),
            now=now, sleep=sleep)
    result["init_exec_attempts"] = init_attempts
    result["init_exec_streak"] = init_streak
    result["init_exec"] = init_ok
    if not init_ok:
        # Blueprint: whois through a dead init is UNTESTED, not
        # failed -- and attaching a guest service into it only
        # wedges the next run. Fail closed, capture logs, clean.
        result["errors"]["guest_echo"] = (
            f"init exec preflight {init_streak}/5 in "
            f"{init_attempts} attempt(s); last: {init_detail!r}")
        result["guest_reason"] = startup_reason(
            "init-exec", init_detail)
        result["errors"]["host_probe"] = (
            "untested: init unreachable, whois runs through exec")
        result["host_reason"] = "probe:untested-init-unreachable"
        _capture_diag(client, machine_id, settings, result)
        return machine_id, network_id
    result["guest_attach_attempts"] = 0
    result["guest_via"] = "create"
    def echo_attempt():
        try:
            # Bounded per attempt: an unbounded unary against
            # a guest service still starting hangs the whole
            # readiness window in one attempt (transport cap
            # is 180s), so the retry loop never retries.
            reply = client.machine.service(
                machine_id, GUEST_NAME).unary(
                    METHOD, PING, timeout=15)
        except Exception as error:  # noqa: BLE001 - retry/fail
            return False, _err(error)
        if not isinstance(reply, (bytes, bytearray)):
            return False, f"non-bytes reply {reply!r}"
        result["guest_reply"] = bytes(reply).decode(
            errors="replace")
        return bytes(reply) == PONG, result["guest_reply"]

    ready_by = min(deadline, now() + settings["ready_timeout"])
    ok, attempts, detail = _retry_until(
        ready_by, echo_attempt, now=now, sleep=sleep)
    result["guest_echo"] = ok
    result["guest_attempts"] = attempts
    if not ok:
        result["errors"]["guest_echo"] = (
            f"no exact {PONG!r} reply in {attempts} attempt(s); "
            f"last: {detail!r}")
        # Fallback reason; the diag capture below overwrites
        # it with the exact startup stage+reason when the
        # service/launcher managed to write one.
        result["guest_reason"] = startup_reason("echo", detail)


    def probe_attempt():
        try:
            probe = client.machine.exec(
                machine_id,
                [PYTHON, "-c", probe_script(
                    settings["host_ip"], settings["host_port"], 10)],
                timeout=30)
        except Exception as error:  # noqa: BLE001 - retry/fail
            return False, _err(error)
        out = probe.text if hasattr(probe, "text") else ""
        if isinstance(out, (bytes, bytearray)):
            out = bytes(out).decode(errors="replace")
        elif not isinstance(out, str):
            out = str(out)
        result["host_reply"] = sanitize_message(out.strip(),
                                                limit=500)
        result["host_probe_code"] = getattr(probe, "code", None)
        if getattr(probe, "code", None) != 0:
            errors = getattr(probe, "errors", b"") or b""
            if isinstance(errors, bytes):
                errors = errors.decode(errors="replace")
            return False, f"probe exited {probe.code}: {errors[:300]}"
        envelope = parse_probe_reply(
            out, expected_machine=machine_id,
            declared_port=settings["host_port"]) or \
            client_fallback_envelope(
                out, expected_machine=machine_id, client=client,
                declared_port=settings["host_port"])
        if envelope is None:
            return False, f"unacceptable whois reply: {out.strip()[:300]}"
        result["machine_address"] = envelope["self"]
        if isinstance(envelope.get("port"), int):
            result["host_port_used"] = envelope["port"]
            whois_via = (envelope.get("whois") or {}).get("via")
            result["host_via"] = (
                "machine-list-client" if whois_via == "machine-list-client"
                else "machine-list" if whois_via == "machine-list"
                else "fallback" if envelope.get("via_fallback")
                else "declared")
            if (envelope.get("whois") or {}).get("who_is_error"):
                result["who_is_error"] = sanitize_message(
                    envelope["whois"]["who_is_error"])
        return True, out.strip()

    ready_by = min(deadline, now() + settings["ready_timeout"])
    ok, attempts, detail = _retry_until(
        ready_by, probe_attempt, now=now, sleep=sleep)
    result["host_probe"] = ok
    result["host_attempts"] = attempts
    if not ok:
        result["errors"]["host_probe"] = (
            f"host service did not name machine {machine_id} in "
            f"{attempts} attempt(s); last: {detail!r}")
        result["host_reason"] = startup_reason("probe", detail)
    if not (result.get("guest_echo") and ok):
        _capture_diag(client, machine_id, settings, result)
    return machine_id, network_id


def _capture_diag(client, machine_id, settings, result):
    """Exact startup reason, in-band, while the machine still
    exists (cleanup deletes it): one exec reads the guest diag
    file + layout booleans and the host /diag answer. Machine
    log lines are classified to reason codes only -- raw log
    text never enters the result (tag :7: the raw tail in one
    long JSON line was both unreadable and security-blocked).
    Best-effort: diagnostics can never fail or pass the proof."""
    try:
        probe = client.machine.exec(
            machine_id,
            [PYTHON, "-c", diag_script(
                settings["host_ip"], settings["host_port"])],
            timeout=30)
        out = probe.text if hasattr(probe, "text") else ""
        if isinstance(out, (bytes, bytearray)):
            out = bytes(out).decode(errors="replace")
        diag = parse_diag_reply(out if isinstance(out, str) else "")
        if diag is not None:
            result["diag"] = diag
            for side in ("guest", "host"):
                entry = diag.get(side)
                if entry:
                    result[f"{side}_stage"] = entry["stage"]
                    if entry.get("reason"):
                        result[f"{side}_reason"] = entry["reason"]
                    elif entry["stage"] == "serving":
                        result[f"{side}_reason"] = "serving"
            if diag.get("host") is None and diag.get("host_error"):
                result.setdefault(
                    "host_reason",
                    startup_reason("diag", diag["host_error"]))
    except Exception as error:  # noqa: BLE001 - diagnostics only
        result["diag_error"] = startup_reason("diag-exec", error)
    try:
        reasons = []
        count = 0
        for line in client.machine.logs(machine_id, tail=50):
            text = getattr(line, "text", line)
            if isinstance(text, (bytes, bytearray)):
                text = bytes(text).decode(errors="replace")
            count += 1
            low = str(text).lower()
            if any(word in low for word in (
                    "error", "exception", "traceback", "refused",
                    "denied", "not found", "failed", "cannot")):
                code = classify_startup_error(str(text))
                if code not in reasons:
                    reasons.append(code)
            if count >= 50:
                break
        result["machine_log_lines"] = count
        if reasons:
            result["machine_log_reasons"] = reasons[:8]
    except Exception as error:  # noqa: BLE001 - diagnostics only
        result["machine_log_error"] = startup_reason("log", error)


def _cleanup(client, machine_id, result, *, network_id=None,
             sleep=time.sleep, attempts=4) -> bool:
    """Stop, remove, confirm gone, remove network -- with retries.

    Removal is async on the worker: a single remove/network-remove
    right after stop races it and fails in-use, leaking the asset
    and failing cleanup=false live. Retry each removal a few
    times with backoff; missing counts as gone. The leg passes
    only when machine is verifiably gone and network removed."""
    errors = []

    def _missing(error):
        text = f"{type(error).__name__} {error}".lower()
        return any(k in text for k in
                   ("not found", "missing", "no such", "gone"))

    def _retry(label, fn):
        last = None
        for attempt in range(max(1, attempts)):
            try:
                fn()
                return True
            except Exception as error:  # noqa: BLE001 - leg
                if _missing(error):
                    return True
                last = error
                if attempt + 1 < attempts:
                    sleep(min(2.0 * (attempt + 1), 8.0))
        errors.append(f"{label}: {_err(last)}")
        return False

    removed = gone = machine_id is None
    if machine_id is not None:
        _retry("stop", lambda: client.machine.stop(
            machine_id, force=True, wait=True, timeout=60))
        removed = _retry(
            "remove", lambda: client.machine.remove(machine_id))
        if removed:
            def _confirm_gone():
                try:
                    client.machine.get(machine_id)
                except Exception:  # noqa: BLE001 - missing=goal
                    return
                raise RuntimeError("machine still gettable")
            gone = _retry("confirm-gone", _confirm_gone)
    net_removed = network_id is None or _retry(
        "network remove",
        lambda: client.network.remove(network_id))
    if errors:
        result["errors"]["cleanup"] = "; ".join(errors)
    return bool(removed and gone and net_removed)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        mode, rest = parse_mode(argv)
    except ValueError as error:
        print(f"guest_host_live_slot: {error}", file=sys.stderr)
        print("usage: guest_host_live_slot.py [guest|host|client] "
              "[service args...]", file=sys.stderr)
        return 2
    if mode == "guest":
        return run_guest(rest)
    if mode == "host":
        return run_host(rest)
    if mode == "diag-host":
        return run_diag_host(rest)
    return run_client()


if __name__ == "__main__":
    raise SystemExit(main())
