"""Guest/host service runtimes, mirroring TS serveGuestService /
hostServiceRuntime (sdk/typescript/src/services.ts + internal/guest.ts
+ internal/hosted.ts), sync-first Python idiom.

Guest side: init starts the service process with the path of its unix
socket as the last argument. ``serve_guest_service(contract)`` binds a
gRPC server there implementing virtax.init.Guest (Configure/Hook) and
any raw-byte methods the contract exposes to callers through
Inside.Call. The contract is any object with:

    def init(self, *, config, machine, why): ...   # why: started|config-changed
    def hook(self, *, moment): ...  # before-capture|after-start-from-point|after-wake

Host side: the worker starts the service with --listen=, --config= (a
JSON file) and --worker= (its unix socket). ``host_service_runtime()``
parses that, and answers who_is(address) plus service(machine, name)
guest channels over virtax.cluster.Hosted on the worker socket.

Both speak dynamic protobuf from the bundled descriptor set, same as
the client transport; no generated stubs. Verification status is
documented in ARCHITECTURE.md: unit-tested over a real unix-socket
gRPC round trip locally; not yet exercised inside a live guest/host
service slot on a real cluster.
"""
from __future__ import annotations

import json
import os
import sys
from concurrent import futures
from pathlib import Path

from .errors import fail
from .ids import ref
from .models import Machine
from .streams import GuestChannel
from .transport import (_descriptor_pool, _from_wire, _grpc_error,
                        _message_classes, _to_wire)

_HOOKS = {
    "HOOK_BEFORE_CAPTURE": "before-capture",
    "HOOK_AFTER_START_FROM_POINT": "after-start-from-point",
    "HOOK_AFTER_WAKE": "after-wake",
}


def _grpc():
    try:
        import grpc
    except ImportError as e:  # pragma: no cover
        raise fail("unavailable", "no-grpcio",
                   "grpcio is not installed: pip install branchbox") from e
    return grpc


class ServedGuestService:
    """TS ServedGuestService: the socket served, close() to stop."""

    def __init__(self, socket: str, server):
        self.socket = socket
        self._server = server

    def close(self, grace: float = 1.0):
        self._server.stop(grace)

    def wait(self):
        self._server.wait_for_termination()


def serve_guest_service(contract, *, args=None, methods=None,
                        descriptor_path=None) -> ServedGuestService:
    """TS serveGuestService(contract, {args, methods}). ``methods`` maps
    a full gRPC path ("/pkg.Service/Method") to a bytes->bytes handler
    for the service's own protocol, exactly like TS."""
    grpc = _grpc()
    argv = list(sys.argv[1:] if args is None else args)
    socket = argv[-1] if argv else None
    if not socket or socket.startswith("-"):
        raise fail("invalid", "not-a-guest-service",
                   "a guest service is started by init with the path of "
                   "its socket after its own arguments")
    pool = _descriptor_pool(descriptor_path)
    configure_in, configure_out = _message_classes(pool, "Guest",
                                                   "Configure")
    hook_in, hook_out = _message_classes(pool, "Guest", "Hook")

    def configure(request, context):
        wire = _to_wire(request)
        config = wire.get("config")
        if config:
            try:
                config = json.loads(config)
            except (ValueError, TypeError):
                pass  # TS keeps the raw string when it is not JSON
        why = ("config-changed" if wire.get("why") == "WHY_CONFIG_CHANGED"
               else "started")
        try:
            contract.init(config=config, machine=wire.get("machine", ""),
                          why=why)
        except Exception as error:
            context.abort(grpc.StatusCode.INTERNAL, str(error))
        return _from_wire(configure_out, {"configured": True})

    def hook(request, context):
        wire = _to_wire(request)
        moment = _HOOKS.get(wire.get("moment"), "before-capture")
        try:
            contract.hook(moment=moment)
        except Exception as error:
            context.abort(grpc.StatusCode.INTERNAL, str(error))
        return _from_wire(hook_out, {"done": True})

    handlers = {
        "Configure": grpc.unary_unary_rpc_method_handler(
            configure,
            request_deserializer=configure_in.FromString,
            response_serializer=lambda m: m.SerializeToString()),
        "Hook": grpc.unary_unary_rpc_method_handler(
            hook,
            request_deserializer=hook_in.FromString,
            response_serializer=lambda m: m.SerializeToString()),
    }
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    server.add_generic_rpc_handlers(
        (grpc.method_handlers_generic_handler("virtax.init.Guest",
                                              handlers),))
    for path, handle in (methods or {}).items():
        service, _, method = path.strip("/").rpartition("/")
        raw = {method: grpc.unary_unary_rpc_method_handler(
            lambda request, context, h=handle: h(request),
            request_deserializer=lambda b: bytes(b),
            response_serializer=lambda b: bytes(b))}
        server.add_generic_rpc_handlers(
            (grpc.method_handlers_generic_handler(service, raw),))
    # Init may hand a socket path whose parent directory does not
    # exist yet; gRPC bind then fails with a bare cannot-bind and
    # the service never answers Configure. Create it, and name
    # the unix-path length limit instead of failing obscurely.
    if len(socket) > 100:
        raise fail("invalid", "socket-path-too-long",
                   f"guest service socket path is {len(socket)} chars; "
                   "unix sockets cap near 107")
    parent = Path(socket).parent
    if str(parent) not in ("", "."):
        parent.mkdir(parents=True, exist_ok=True)
    Path(socket).unlink(missing_ok=True)
    if server.add_insecure_port(f"unix://{socket}") == 0:
        raise fail("unavailable", "cannot-bind",
                   f"could not bind guest service socket {socket}")
    server.start()
    return ServedGuestService(socket, server)


class _HostedTransport:
    """Transport-shaped adapter over the worker socket, so the existing
    GuestChannel (Inside.Call shape) rides Hosted.Call unchanged: the
    start/chunk wire dicts are the same oneof shape."""

    def __init__(self, channel, pool):
        self._channel = channel
        self._pool = pool

    def unary(self, service, method, request, timeout=10.0):
        grpc = _grpc()
        in_cls, out_cls = _message_classes(self._pool, service, method)
        call = self._channel.unary_unary(
            f"/virtax.cluster.Hosted/{method}",
            request_serializer=lambda m: m.SerializeToString(),
            response_deserializer=out_cls.FromString)
        try:
            # Bounded: a worker socket that accepts but never
            # answers must fail the who_is leg, not hang the HTTP
            # handler thread (and every probe behind it) forever.
            return _to_wire(call(_from_wire(in_cls, request),
                                 timeout=timeout))
        except grpc.RpcError as error:
            raise _grpc_error(error, self._pool) from error

    def bidi(self, service, method, requests):
        grpc = _grpc()
        in_cls, out_cls = _message_classes(self._pool, service, method)
        call = self._channel.stream_stream(
            f"/virtax.cluster.Hosted/{method}",
            request_serializer=lambda m: m.SerializeToString(),
            response_deserializer=out_cls.FromString)
        try:
            for answer in call(_from_wire(in_cls, r) for r in requests):
                yield _to_wire(answer)
        except grpc.RpcError as error:
            raise _grpc_error(error, self._pool) from error

    def close(self):
        self._channel.close()


class HostServiceRuntime:
    """TS HostServiceRuntime: listen/config from the worker's args,
    who_is + service() over the worker socket, close()."""

    def __init__(self, *, listen, config, worker, descriptor_path=None):
        grpc = _grpc()
        self.listen = listen
        self.config = config
        self._pool = _descriptor_pool(descriptor_path)
        self._transport = _HostedTransport(
            grpc.insecure_channel(f"unix://{worker}"), self._pool)

    def who_is(self, address: str, timeout: float = 10.0):
        """The machine on this worker with that address, or None when
        none has it (TS whoIs resolves undefined on missing)."""
        try:
            wire = self._transport.unary("Hosted", "WhoIs",
                                         {"address": address},
                                         timeout=timeout)
        except Exception as error:
            if getattr(getattr(error, "failure", None), "cls", None) \
                    == "missing":
                return None
            raise
        return Machine.from_wire(wire)

    def service(self, machine, service: str) -> GuestChannel:
        return GuestChannel(self._transport, ref(machine), service)

    def close(self):
        self._transport.close()


def host_service_runtime(*, args=None,
                         descriptor_path=None) -> HostServiceRuntime:
    """TS hostServiceRuntime({args}): parse --listen=/--config=/--worker=
    the worker started this process with."""
    argv = list(sys.argv[1:] if args is None else args)

    def given(name):
        prefix = f"--{name}="
        for arg in argv:
            if arg.startswith(prefix):
                return arg[len(prefix):]
        return None

    listen, config_path, worker = (given("listen"), given("config"),
                                   given("worker"))
    if listen is None or config_path is None or worker is None:
        raise fail("invalid", "not-a-host-service",
                   "a host service is started by its worker with "
                   "--listen=, --config= and --worker=")
    try:
        with open(config_path, "rb") as handle:
            raw = handle.read((1 << 20) + 1)
        if len(raw) > (1 << 20):
            raise ValueError("config too large")
        config = json.loads(raw)
    except (OSError, ValueError) as error:
        raise fail("invalid", "unreadable-config",
                   f"the config at {config_path} is not JSON that can "
                   "be read") from error
    return HostServiceRuntime(listen=listen, config=config, worker=worker,
                              descriptor_path=descriptor_path)
