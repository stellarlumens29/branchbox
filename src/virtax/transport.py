"""Wire layer. One call = one control-API RPC, dict in / dict out, exactly
like the TypeScript SDK's internal Wire (unary / stream / duplex).

Endpoint rules mirror TS connect():
  * ``https://name``        -> TLS to name:443 (the public API name)
  * bare name or address    -> plaintext gRPC to <addr>:7400 (cluster LAN)
Auth: ``authorization: Bearer <api key or session>`` metadata.
Env fallbacks: VIRTAX_API / VIRTAX_API_KEY, explicit options win.

Real transport uses dynamic protobuf messages built from a descriptor set
bundled in the package (src/virtax/descriptor.bin, generated from the
Apache-2.0 virtax .proto files by scripts/generate_protos.py; see NOTICE),
so installing needs no manual generate step and no generated Python stubs
are committed.
"""
from __future__ import annotations

import ipaddress
import os
import re
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterable, Iterable, Protocol

from .errors import VirtaxError, detail_type_names, fail, failure_of

API_PORT = 7400
OUTSIDE_PORT = 443
# Bounded gRPC message size both directions (matches the guest
# runtime): an unbounded channel lets a hostile/buggy peer force
# arbitrarily large allocations per message.
CHANNEL_OPTIONS = (
    ("grpc.max_receive_message_length", 16 << 20),
    ("grpc.max_send_message_length", 16 << 20),
)

# service name used by wrappers -> proto package
SERVICE_PACKAGES = {
    "Access": "virtax.control.access", "Certificate": "virtax.control.certificate",
    "Cluster": "virtax.control.cluster", "Disk": "virtax.control.disk",
    "Fs": "virtax.control.fs", "Gateway": "virtax.control.gateway",
    "GuestService": "virtax.control.guest_service", "Host": "virtax.control.host",
    "HostService": "virtax.control.host_service", "Inside": "virtax.control.inside",
    "Issuer": "virtax.control.issuer", "License": "virtax.control.license",
    "Machine": "virtax.control.machine", "Network": "virtax.control.network",
    "Point": "virtax.control.point", "Port": "virtax.control.port",
    "Range": "virtax.control.range",
    "RegistryCredential": "virtax.control.registry",
    "Secret": "virtax.control.secret",
    "UsageReports": "virtax.control.usage_reports",
    "Zone": "virtax.control.zone",
    # runtime sockets (guest service contract / worker hosted socket)
    "Guest": "virtax.init", "Hosted": "virtax.cluster",
}


@dataclass(frozen=True)
class Endpoint:
    target: str          # host:port for grpc channel
    tls: bool
    host: str            # host only, no port, no IPv6 brackets
    port: int = API_PORT


_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


def parse_endpoint(endpoint: str) -> Endpoint:
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise fail("invalid", "not-an-api",
                   f"{endpoint!r} is not an API endpoint")
    if endpoint.startswith("https://"):
        host = endpoint[len("https://"):].rstrip("/")
        labels = host.rstrip(".").split(".")
        ok = (0 < len(host) <= 253 and not host.endswith("..")
              and all(_LABEL.match(x) for x in labels)
              and not all(x.isdigit() for x in labels))
        if not ok:
            raise fail("invalid", "not-an-api",
                       f"{endpoint} is not https:// and a name in DNS, "
                       "written without a port or a path")
        return Endpoint(f"{host}:{OUTSIDE_PORT}", True, host, OUTSIDE_PORT)
    raw = endpoint.strip().rstrip("/")
    if not raw or any(c in raw for c in "/@ \t"):
        raise fail("invalid", "not-an-api", f"{endpoint!r} is not an API endpoint")
    host, port = raw, API_PORT
    if raw.startswith("["):                      # [ipv6] or [ipv6]:port
        end = raw.find("]")
        if end < 0:
            raise fail("invalid", "not-an-api", f"{endpoint!r} is not an API endpoint")
        host, rest = raw[1:end], raw[end + 1:]
        if rest:
            if not rest.startswith(":") or not re.fullmatch(
                    r"[0-9]{1,5}", rest[1:]):
                raise fail("invalid", "not-an-api", f"{endpoint!r} is not an API endpoint")
            port = int(rest[1:])
    elif raw.count(":") == 1:                    # host:port
        host, _, port_s = raw.partition(":")
        if not re.fullmatch(r"[0-9]{1,5}", port_s):
            raise fail("invalid", "not-an-api", f"{endpoint!r} is not an API endpoint")
        port = int(port_s)
    # else: bare host, IPv4, or bare IPv6 (default port)
    if not 1 <= port <= 65535 or not host:
        raise fail("invalid", "not-an-api", f"{endpoint!r} is not an API endpoint")
    if "%" in host:
        # IPv6 zone ids (fe80::1%eth0) are not gRPC targets and
        # would skip the plaintext warning as link-local.
        raise fail("invalid", "not-an-api", f"{endpoint!r} is not an API endpoint")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        labels = host.rstrip(".").split(".")
        if len(host) > 253 or host.endswith("..") \
                or not all(_LABEL.match(x) for x in labels):
            raise fail("invalid", "not-an-api", f"{endpoint!r} is not an API endpoint")
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return Endpoint(target, False, host, port)


def _check_timeout(timeout):
    if timeout is not None and (isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout != timeout or timeout in (float("inf"), float("-inf"))
            or timeout <= 0 or timeout > 86400):
        raise fail("invalid", "bad-timeout",
                   "timeout must be a finite number in (0, 86400] or None")
    return timeout


def _warn_plaintext(ep: Endpoint, proof) -> None:
    """Bearer proof over plaintext gRPC is only sane on a cluster LAN.
    Warn loudly when the endpoint looks public; https://name is TLS."""
    if ep.tls or not proof:
        return
    host = ep.host.lower()
    if host in ("localhost",) or host.endswith(".local"):
        return
    try:
        addr = ipaddress.ip_address(host)
        # Explicit LAN ranges only: is_private also covers
        # TEST-NET/documentation/reserved space, which is not a
        # trusted LAN and must still warn.
        lan = [ipaddress.ip_network(cidr) for cidr in (
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
            "127.0.0.0/8", "169.254.0.0/16", "::1/128",
            "fe80::/10", "fc00::/7")]
        if any(addr.version == net.version and addr in net for net in lan):
            return
    except ValueError:
        pass
    warnings.warn(
        f"virtax endpoint {ep.host} is plaintext gRPC and an API key/"
        "session will be sent as a Bearer token in clear text; use "
        "https://<name> outside a trusted cluster LAN",
        UserWarning, stacklevel=3)


def _check_proof(proof, what):
    if proof is None:
        return None
    if not isinstance(proof, str) or not proof or len(proof) > 8192 \
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127
                   for c in proof):
        raise fail("invalid", "bad-proof",
                   f"{what} must be a non-empty string without "
                   "whitespace/control characters")
    return proof


def resolve_options(endpoint=None, api_key=None, session=None):
    if endpoint is not None and (not isinstance(endpoint, str)
                                 or not endpoint.strip()):
        raise fail("invalid", "not-an-api",
                   "endpoint must be a non-empty string")
    endpoint = endpoint or os.environ.get("VIRTAX_API") or None
    if endpoint is None:
        raise fail("invalid", "no-api",
                   "no API was given, and VIRTAX_API is not set")
    if api_key is not None and session is not None:
        raise fail("invalid", "ambiguous-proof",
                   "pass api_key= or session=, not both")
    proof = _check_proof(api_key, "api_key") \
        or _check_proof(session, "session") \
        or _check_proof(os.environ.get("VIRTAX_API_KEY") or None,
                        "VIRTAX_API_KEY")
    return endpoint, proof


class Transport(Protocol):
    def unary(self, service: str, method: str, request: dict) -> dict: ...
    def server_stream(self, service: str, method: str,
                      request: dict) -> Iterable[dict]: ...
    def bidi(self, service: str, method: str,
             requests: Iterable[dict]) -> Iterable[dict]: ...
    def close(self) -> None: ...


class AsyncTransport(Protocol):
    async def unary(self, service: str, method: str, request: dict) -> dict: ...
    def server_stream(self, service: str, method: str,
                      request: dict) -> AsyncIterable[dict]: ...
    def bidi(self, service: str, method: str,
             requests: AsyncIterable[dict]) -> AsyncIterable[dict]: ...
    async def close(self) -> None: ...


def _descriptor_pool(descriptor_path: str | Path | None):
    # An explicitly configured descriptor (argument or env) that
    # does not exist is an operator error, never a silent fallback
    # to the bundled set: the caller believes their descriptor is
    # in force. Only the unconfigured default may fall through.
    explicit = descriptor_path or os.environ.get("VIRTAX_DESCRIPTOR")
    if explicit and not Path(explicit).exists() \
            if isinstance(explicit, (str, Path)) else explicit:
        raise fail("unavailable", "no-descriptor",
                   "configured virtax descriptor does not exist")
    try:
        from google.protobuf import descriptor_pb2, descriptor_pool
    except ImportError as e:  # pragma: no cover - env dependent
        raise fail("unavailable", "no-protobuf",
                   "protobuf is not installed: pip install branchbox") from e
    candidates = [explicit] if explicit else [
        Path(__file__).with_name("descriptor.bin"),
    ]
    for cand in candidates:
        if cand is not None and not isinstance(cand, (str, Path)):
            raise fail("invalid", "bad-descriptor-path",
                       "descriptor_path must be a path string")
        if cand and Path(cand).exists():
            pool = descriptor_pool.DescriptorPool()
            with open(cand, "rb") as handle:
                blob = handle.read((64 << 20) + 1)
            if len(blob) > (64 << 20):
                raise fail("invalid", "descriptor-too-large",
                           "descriptor set exceeds 64 MiB")
            try:
                fds = descriptor_pb2.FileDescriptorSet.FromString(blob)
            except Exception as exc:
                raise fail("invalid", "bad-descriptor",
                           f"descriptor set does not parse: {exc}") from exc
            added = skipped = 0
            for f in fds.file:
                try:
                    pool.Add(f)
                    added += 1
                except Exception:
                    skipped += 1  # well-known types already present
            if fds.file and not added:
                raise fail("invalid", "bad-descriptor",
                           f"no descriptor file could be added "
                           f"({skipped} skipped); set is conflicting "
                           "or corrupt")
            return pool
    raise fail("unavailable", "no-descriptor",
               "no virtax descriptor set found: run scripts/generate_protos.py "
               "against a virtax checkout (see README)")


def _message_classes(pool, service: str, method: str):
    from google.protobuf import message_factory
    if service not in SERVICE_PACKAGES:
        raise fail("invalid", "unknown-service",
                   f"unknown virtax service {service!r}")
    full = f"{SERVICE_PACKAGES[service]}.{service}"
    try:
        svc = pool.FindServiceByName(full)
        m = svc.methods_by_name[method]
    except (KeyError, Exception) as exc:
        raise fail("invalid", "unknown-method",
                   f"descriptor has no {service}.{method}") from exc
    factory = message_factory.MessageFactory(pool)
    get = getattr(factory, "GetPrototype", None) or message_factory.GetMessageClass
    return get(m.input_type), get(m.output_type)


def _to_wire(msg) -> dict:
    from google.protobuf import json_format
    wire = json_format.MessageToDict(
        msg, preserving_proto_field_name=True, use_integers_for_enums=False)
    _restore_bytes(msg, wire)
    return wire


def _restore_bytes(msg, wire) -> None:
    """MessageToDict base64-encodes bytes fields; the wire dict convention
    in this SDK carries raw bytes (fs paths/names, exec output), so walk
    the descriptor and put the real bytes back."""
    if not isinstance(wire, dict):
        return
    for field, value in msg.ListFields():
        if getattr(field, "is_map", False):
            continue
        key = field.name
        if key not in wire:
            continue
        if field.message_type is not None:
            if getattr(field, "is_repeated", False):
                for sub, sub_wire in zip(value, wire[key]):
                    _restore_bytes(sub, sub_wire)
            elif isinstance(wire[key], dict):
                _restore_bytes(value, wire[key])
        elif field.type == 12:  # TYPE_BYTES
            if getattr(field, "is_repeated", False):
                wire[key] = [bytes(v) for v in value]
            else:
                wire[key] = bytes(value)


def _from_wire(cls, data: dict):
    from google.protobuf import json_format
    msg = cls()
    try:
        json_format.ParseDict(_bytes_to_b64(data), msg)
    except RecursionError as exc:
        raise fail("invalid", "bad-request",
                   "request is nested too deeply") from exc
    except Exception as exc:
        # ParseDict errors echo request values; the request may
        # carry secrets/env/passwords, so never forward its text.
        raise fail("invalid", "bad-request",
                   "request does not match the descriptor") from exc
    return msg


def _bytes_to_b64(data: Any, _depth: int = 0) -> Any:
    """json_format wants base64 for bytes fields; wrappers pass raw bytes."""
    import base64
    if _depth > 64:
        raise fail("invalid", "bad-request",
                   "request is nested too deeply")
    if isinstance(data, (bytes, bytearray)):
        return base64.b64encode(bytes(data)).decode()
    if isinstance(data, dict):
        return {k: _bytes_to_b64(v, _depth + 1)
                for k, v in data.items()}
    if isinstance(data, (list, tuple)):
        return [_bytes_to_b64(v, _depth + 1) for v in data]
    return data


def _status_details_bin(e: Exception) -> bytes | None:
    metadata = getattr(e, "trailing_metadata", None)
    if metadata is None:
        return None
    try:
        for key, value in metadata() or ():
            if key == "grpc-status-details-bin":
                return value if isinstance(value, (bytes, bytearray)) \
                    else str(value).encode("latin-1")
    except Exception:
        return None
    return None


def _grpc_error(e: Exception, pool=None) -> VirtaxError:
    """One gRPC error -> VirtaxError with failure details decoded
    (errors.failure_of, TS failureOf parity)."""
    if isinstance(e, VirtaxError):
        return e
    status = _status_of(e)
    try:
        details = getattr(e, "details", lambda: str(e))() or ""
    except Exception:
        details = str(e)
    if not isinstance(details, str):
        details = str(details)
    return failure_of(status, details[:8192],
                      _status_details_bin(e), pool)


# -- leader following (TS internal/wire.ts, bare endpoints only) ----------

LEADER_WAIT = 10.0  # seconds to keep asking through a leader election


def host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host and not host.startswith("[") \
        else f"{host}:{port}"


def resolve_all(host: str, port: int) -> list[str]:
    """Every address a bare endpoint name resolves to (TS resolveAll)."""
    import socket
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except OSError:
        return [host]
    out = []
    for info in infos:
        address = info[4][0]
        if address not in out:
            out.append(address)
            if len(out) >= 64:
                break
    return out or [host]


def _same_address(left, right) -> bool:
    """Address identity for leader following: IPs compare by value
    (fd00::1 == fd00:0:0:0::1), names case/trailing-dot-insensitively.
    Anything unparseable only matches itself exactly."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    try:
        return ipaddress.ip_address(left) == ipaddress.ip_address(right)
    except ValueError:
        return left.rstrip(".").lower() == right.rstrip(".").lower()


def choose_leader(nodes_answer: dict, known: list[str], resolve_fn,
                  reachable_fn=None) -> str | None:
    """The leader control's address, followed ONLY when it is already
    a known address (one the configured endpoint itself resolved to);
    else None (keep the answering node).

    Reachability is not identity: following a Cluster.Nodes answer to
    an unknown-but-reachable address would let a compromised/MITM
    plaintext node redirect the client -- Bearer token included -- to
    an attacker endpoint. ``reachable_fn`` is accepted for signature
    compatibility and deliberately never consulted. The known entry
    itself is returned, never the server-supplied spelling. TLS
    (https://) endpoints never follow at all (find_leader returns
    early): the token only ever goes to the configured name under
    certificate validation."""
    if not isinstance(nodes_answer, dict):
        return None
    leader = nodes_answer.get("leader")
    if not leader or not isinstance(leader, str):
        return None
    controls = nodes_answer.get("controls")
    if not isinstance(controls, (list, tuple)):
        return None
    for control in controls[:1024]:
        if not isinstance(control, dict) or control.get("name") != leader:
            continue
        at = control.get("at")
        if not isinstance(at, str) or not at or at != at.strip() \
                or any(c in at for c in "/@ \t"):
            return None
        for address in list(resolve_fn(at) or [])[:64]:
            for trusted in list(known or [])[:64]:
                if _same_address(address, trusted):
                    return trusted
        return None
    return None


def is_no_leader(details_bin: bytes | None) -> bool:
    return "virtax.cluster.NoLeader" in detail_type_names(details_bin)


def no_leader_delays(wait: float = LEADER_WAIT):
    """Retry backoff through an election: 200ms doubling to 1s (TS)."""
    if isinstance(wait, bool) or not isinstance(wait, (int, float)) \
            or wait != wait or wait in (float("inf"), float("-inf")) \
            or not 0 <= wait <= 3600:
        raise ValueError("wait must be a finite number in 0..3600")
    delay, waited = 0.2, 0.0
    while waited < wait:
        yield delay
        waited += delay
        delay = min(delay * 2, 1.0)


class _LeaderState:
    """Known control addresses + current leader, TS Client selection:
    leader when set, else round-robin over known."""

    def __init__(self, host: str, port: int, tls: bool):
        self.host, self.port, self.tls = host, port, tls
        self.known: list[str] = [host] if tls else resolve_all(host, port)[:64]
        self.leader: str | None = None
        self._next = 0

    def pick(self) -> str:
        if self.leader:
            return self.leader
        address = self.known[self._next % len(self.known)]
        self._next += 1
        return address

    def target(self, address: str) -> str:
        return host_port(address, self.port)

    def note_unavailable(self):
        """TS: a bare UNAVAILABLE clears the leader / rotates."""
        self.leader = None


class GrpcTransport:
    """Sync dynamic-protobuf transport. Bare endpoints follow the leader
    via Cluster.Nodes only to an already-known address (never an
    unknown reachable redirect -- the Bearer token rides along);
    https:// outside stays on its name under TLS.
    NoLeader answers retry through the election (unary, and streams
    before their first item; bidi never, requests may be consumed)."""

    def __init__(self, endpoint: str, proof: str | None = None,
                 descriptor_path=None, timeout=None):
        try:
            import grpc
        except ImportError as e:  # pragma: no cover
            raise fail("unavailable", "no-grpcio",
                       "grpcio is not installed: pip install branchbox") from e
        self._grpc = grpc
        ep = parse_endpoint(endpoint)
        self.endpoint = ep
        self._timeout = _check_timeout(timeout)
        _check_proof(proof, "proof")
        _warn_plaintext(ep, proof)
        self._pool = _descriptor_pool(descriptor_path)
        self._state = _LeaderState(ep.host, ep.port, ep.tls)
        self._channels: dict[str, Any] = {}
        self._closed = False
        import threading
        self._channel_lock = threading.Lock()
        self._metadata = ((("authorization", f"Bearer {proof}"),)
                          if proof else ())

    def _channel_for(self, address: str):
        with self._channel_lock:
            if self._closed:
                raise fail("unavailable", "closed",
                           "transport is closed")
            if address not in self._channels:
                if len(self._channels) >= 64:
                    raise fail("unavailable", "too-many-channels",
                               "channel cap reached")
                target = self._state.target(address)
                if self.endpoint.tls:
                    creds = self._grpc.ssl_channel_credentials()
                    self._channels[address] = self._grpc.secure_channel(
                        target, creds, options=CHANNEL_OPTIONS)
                else:
                    self._channels[address] = \
                        self._grpc.insecure_channel(target,
                                                   options=CHANNEL_OPTIONS)
            return self._channels[address]

    def _callable(self, channel, service, method, kind):
        req_cls, res_cls = _message_classes(self._pool, service, method)
        path = f"/{SERVICE_PACKAGES[service]}.{service}/{method}"
        fn = getattr(channel, kind)
        return fn(path,
                  request_serializer=lambda d: _from_wire(
                      req_cls, d).SerializeToString(),
                  response_deserializer=lambda b: _to_wire(
                      res_cls.FromString(b)))

    def find_leader(self):
        """Best-effort Cluster.Nodes leader lookup; never raises."""
        if self.endpoint.tls:
            return
        try:
            answer = self._callable(
                self._channel_for(self._state.pick()),
                "Cluster", "Nodes", "unary_unary")(
                    {}, metadata=self._metadata,
                    timeout=min(5, self._timeout or 5))
            leader = choose_leader(
                answer, self._state.known,
                lambda at: resolve_all(at, self._state.port))
            if leader:
                # choose_leader only returns a known address, so the
                # known set never grows from a server answer.
                self._state.leader = leader
        except Exception:
            pass

    def _raw_unary(self, service, method, request):
        channel = self._channel_for(self._state.pick())
        return self._callable(channel, service, method, "unary_unary")(
            request, metadata=self._metadata, timeout=self._timeout)

    def unary(self, service, method, request):
        delays = no_leader_delays()
        while True:
            try:
                return self._raw_unary(service, method, request)
            except Exception as e:
                details_bin = _status_details_bin(e)
                if is_no_leader(details_bin):
                    delay = next(delays, None)
                    if delay is not None:
                        import time
                        time.sleep(delay)
                        self.find_leader()
                        continue
                elif not details_bin and _status_of(e) == 14:
                    self._state.note_unavailable()
                    self.find_leader()
                raise _grpc_error(e, self._pool) from e

    def server_stream(self, service, method, request):
        delays = no_leader_delays()
        while True:
            started = False
            try:
                channel = self._channel_for(self._state.pick())
                for item in self._callable(
                        channel, service, method, "unary_stream")(
                        request, metadata=self._metadata, timeout=self._timeout):
                    started = True
                    yield item
                return
            except Exception as e:
                details_bin = _status_details_bin(e)
                if not started and is_no_leader(details_bin):
                    delay = next(delays, None)
                    if delay is not None:
                        import time
                        time.sleep(delay)
                        self.find_leader()
                        continue
                if not details_bin and _status_of(e) == 14:
                    self._state.note_unavailable()
                    self.find_leader()
                raise _grpc_error(e, self._pool) from e

    def bidi(self, service, method, requests):
        try:
            channel = self._channel_for(self._state.pick())
            yield from self._callable(channel, service, method,
                                      "stream_stream")(
                iter(requests), metadata=self._metadata, timeout=self._timeout)
        except Exception as e:
            raise _grpc_error(e, self._pool) from e

    def close(self):
        with self._channel_lock:
            self._closed = True
            channels = list(self._channels.values())
            self._channels.clear()
        for channel in channels:
            try:
                channel.close()
            except Exception:
                pass


def _status_of(e: Exception) -> int:
    try:
        code = getattr(e, "code", lambda: None)()
        value = code.value[0] if code is not None else 14
    except Exception:
        return 14
    return value if isinstance(value, int) \
        and not isinstance(value, bool) and 0 <= value <= 16 else 14


class AsyncGrpcTransport:
    """Async mirror: leader following + NoLeader retry as GrpcTransport."""

    def __init__(self, endpoint: str, proof: str | None = None,
                 descriptor_path=None, timeout=None):
        try:
            import grpc
        except ImportError as e:  # pragma: no cover
            raise fail("unavailable", "no-grpcio",
                       "grpcio is not installed: pip install branchbox") from e
        self._grpc = grpc
        ep = parse_endpoint(endpoint)
        self.endpoint = ep
        self._timeout = _check_timeout(timeout)
        _check_proof(proof, "proof")
        _warn_plaintext(ep, proof)
        self._pool = _descriptor_pool(descriptor_path)
        self._state = _LeaderState(ep.host, ep.port, ep.tls)
        self._channels: dict[str, Any] = {}
        self._closed = False
        import threading
        self._channel_lock = threading.Lock()
        self._metadata = ((("authorization", f"Bearer {proof}"),)
                          if proof else ())

    def _channel_for(self, address: str):
        with self._channel_lock:
            if self._closed:
                raise fail("unavailable", "closed",
                           "transport is closed")
            if address not in self._channels:
                if len(self._channels) >= 64:
                    raise fail("unavailable", "too-many-channels",
                               "channel cap reached")
                target = self._state.target(address)
                if self.endpoint.tls:
                    creds = self._grpc.ssl_channel_credentials()
                    self._channels[address] = \
                        self._grpc.aio.secure_channel(target, creds,
                                                      options=CHANNEL_OPTIONS)
                else:
                    self._channels[address] = \
                        self._grpc.aio.insecure_channel(target,
                                                        options=CHANNEL_OPTIONS)
            return self._channels[address]

    def _callable(self, channel, service, method, kind):
        req_cls, res_cls = _message_classes(self._pool, service, method)
        path = f"/{SERVICE_PACKAGES[service]}.{service}/{method}"
        fn = getattr(channel, kind)
        return fn(path,
                  request_serializer=lambda d: _from_wire(
                      req_cls, d).SerializeToString(),
                  response_deserializer=lambda b: _to_wire(
                      res_cls.FromString(b)))

    async def find_leader(self):
        # Same rule as sync: TLS never follows; plaintext follows only
        # to an already-known address (choose_leader), never to an
        # unknown reachable one -- the Bearer token rides along.
        if self.endpoint.tls:
            return
        try:
            answer = await self._callable(
                self._channel_for(self._state.pick()),
                "Cluster", "Nodes", "unary_unary")(
                    {}, metadata=self._metadata,
                    timeout=min(5, self._timeout or 5))
            leader = choose_leader(
                answer, self._state.known,
                lambda at: resolve_all(at, self._state.port))
            if leader:
                self._state.leader = leader
        except Exception:
            pass

    async def unary(self, service, method, request):
        import asyncio
        delays = no_leader_delays()
        while True:
            try:
                channel = self._channel_for(self._state.pick())
                return await self._callable(
                    channel, service, method, "unary_unary")(
                        request, metadata=self._metadata, timeout=self._timeout)
            except Exception as e:
                details_bin = _status_details_bin(e)
                if is_no_leader(details_bin):
                    delay = next(delays, None)
                    if delay is not None:
                        await asyncio.sleep(delay)
                        await self.find_leader()
                        continue
                elif not details_bin and _status_of(e) == 14:
                    self._state.note_unavailable()
                    await self.find_leader()
                raise _grpc_error(e, self._pool) from e

    async def server_stream(self, service, method, request):
        import asyncio
        delays = no_leader_delays()
        while True:
            started = False
            try:
                channel = self._channel_for(self._state.pick())
                async for item in self._callable(
                        channel, service, method, "unary_stream")(
                        request, metadata=self._metadata, timeout=self._timeout):
                    started = True
                    yield item
                return
            except Exception as e:
                details_bin = _status_details_bin(e)
                if not started and is_no_leader(details_bin):
                    delay = next(delays, None)
                    if delay is not None:
                        await asyncio.sleep(delay)
                        await self.find_leader()
                        continue
                if not details_bin and _status_of(e) == 14:
                    self._state.note_unavailable()
                    await self.find_leader()
                raise _grpc_error(e, self._pool) from e

    async def bidi(self, service, method, requests):
        async def gen():
            async for r in requests:
                yield r
        try:
            channel = self._channel_for(self._state.pick())
            async for item in self._callable(
                    channel, service, method, "stream_stream")(
                    gen(), metadata=self._metadata, timeout=self._timeout):
                yield item
        except Exception as e:
            raise _grpc_error(e, self._pool) from e

    async def close(self):
        with self._channel_lock:
            self._closed = True
            channels = list(self._channels.values())
            self._channels.clear()
        for channel in channels:
            try:
                await channel.close()
            except Exception:
                pass  # one bad channel must not strand the rest
