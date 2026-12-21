"""Wire layer. One call = one control-API RPC, dict in / dict out, exactly
like the TypeScript SDK's internal Wire (unary / stream / duplex).

Endpoint rules mirror TS connect():
  * ``https://name``        -> TLS to name:443 (the public API name)
  * bare name or address    -> plaintext gRPC to <addr>:7400 (cluster LAN)
Auth: ``authorization: Bearer <api key or session>`` metadata.
Env fallbacks: VIRTAX_API / VIRTAX_API_KEY, explicit options win.

Real transport uses dynamic protobuf messages built from a descriptor set
(scripts/generate_protos.py), so no generated Python stubs are committed and
the SDK tracks the proto files, not a stale codegen snapshot.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterable, Iterable, Protocol

from .errors import GRPC_STATUS_TO_CLASS, Failure, VirtaxError, fail

API_PORT = 7400
OUTSIDE_PORT = 443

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
}


@dataclass(frozen=True)
class Endpoint:
    target: str          # host:port for grpc channel
    tls: bool
    host: str


_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


def parse_endpoint(endpoint: str) -> Endpoint:
    if endpoint.startswith("https://"):
        host = endpoint[len("https://"):].rstrip("/")
        labels = host.rstrip(".").split(".")
        ok = (0 < len(host) <= 253 and all(_LABEL.match(x) for x in labels)
              and not all(x.isdigit() for x in labels))
        if not ok:
            raise fail("invalid", "not-an-api",
                       f"{endpoint} is not https:// and a name in DNS, "
                       "written without a port or a path")
        return Endpoint(f"{host}:{OUTSIDE_PORT}", True, host)
    host = endpoint.strip().rstrip("/")
    if not host or "/" in host:
        raise fail("invalid", "not-an-api", f"{endpoint!r} is not an API endpoint")
    target = host if re.search(r":\d+$", host) else f"{host}:{API_PORT}"
    return Endpoint(target, False, host)


def resolve_options(endpoint=None, api_key=None, session=None):
    endpoint = endpoint or os.environ.get("VIRTAX_API") or None
    if endpoint is None:
        raise fail("invalid", "no-api",
                   "no API was given, and VIRTAX_API is not set")
    proof = api_key or session or os.environ.get("VIRTAX_API_KEY") or None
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
    try:
        from google.protobuf import descriptor_pb2, descriptor_pool
    except ImportError as e:  # pragma: no cover - env dependent
        raise fail("unavailable", "no-protobuf",
                   "protobuf is not installed: pip install branchbox") from e
    candidates = [descriptor_path] if descriptor_path else [
        os.environ.get("VIRTAX_DESCRIPTOR"),
        Path(__file__).with_name("descriptor.bin"),
    ]
    for cand in candidates:
        if cand and Path(cand).exists():
            pool = descriptor_pool.DescriptorPool()
            fds = descriptor_pb2.FileDescriptorSet.FromString(Path(cand).read_bytes())
            for f in fds.file:
                try:
                    pool.Add(f)
                except Exception:
                    pass  # well-known types already in the default pool
            return pool
    raise fail("unavailable", "no-descriptor",
               "no virtax descriptor set found: run scripts/generate_protos.py "
               "against a virtax checkout (see README)")


def _message_classes(pool, service: str, method: str):
    from google.protobuf import message_factory
    full = f"{SERVICE_PACKAGES[service]}.{service}"
    svc = pool.FindServiceByName(full)
    m = svc.methods_by_name[method]
    factory = message_factory.MessageFactory(pool)
    return factory.GetPrototype(m.input_type), factory.GetPrototype(m.output_type)


def _to_wire(msg) -> dict:
    from google.protobuf import json_format
    return json_format.MessageToDict(
        msg, preserving_proto_field_name=True, use_integers_for_enums=False)


def _from_wire(cls, data: dict):
    from google.protobuf import json_format
    msg = cls()
    json_format.ParseDict(_bytes_to_b64(data), msg)
    return msg


def _bytes_to_b64(data: Any) -> Any:
    """json_format wants base64 for bytes fields; wrappers pass raw bytes."""
    import base64
    if isinstance(data, (bytes, bytearray)):
        return base64.b64encode(bytes(data)).decode()
    if isinstance(data, dict):
        return {k: _bytes_to_b64(v) for k, v in data.items()}
    if isinstance(data, (list, tuple)):
        return [_bytes_to_b64(v) for v in data]
    return data


def _grpc_error(e: Exception) -> VirtaxError:
    code = getattr(e, "code", lambda: None)()
    status = code.value[0] if code is not None else 14
    cls = GRPC_STATUS_TO_CLASS.get(status, "unavailable")
    details = getattr(e, "details", lambda: str(e))() or str(e)
    return VirtaxError(Failure(cls, "api-error", details, {"grpc_status": status}))


class GrpcTransport:
    """Sync dynamic-protobuf transport. Leader following (Cluster.Nodes) is
    a documented TODO; calls go to the endpoint given, as with https://."""

    def __init__(self, endpoint: str, proof: str | None = None,
                 descriptor_path=None):
        try:
            import grpc
        except ImportError as e:  # pragma: no cover
            raise fail("unavailable", "no-grpcio",
                       "grpcio is not installed: pip install branchbox") from e
        self._grpc = grpc
        ep = parse_endpoint(endpoint)
        self.endpoint = ep
        self._pool = _descriptor_pool(descriptor_path)
        creds = grpc.ssl_channel_credentials() if ep.tls else None
        self._channel = (grpc.secure_channel(ep.target, creds) if ep.tls
                         else grpc.insecure_channel(ep.target))
        self._metadata = (("authorization", f"Bearer {proof}"),) if proof else ()

    def _callable(self, service, method, kind):
        req_cls, res_cls = _message_classes(self._pool, service, method)
        path = f"/{SERVICE_PACKAGES[service]}.{service}/{method}"
        fn = getattr(self._channel, kind)
        return fn(path, request_serializer=lambda d: _from_wire(req_cls, d).SerializeToString(),
                  response_deserializer=lambda b: _to_wire(res_cls.FromString(b)))

    def unary(self, service, method, request):
        try:
            return self._callable(service, method, "unary_unary")(
                request, metadata=self._metadata)
        except Exception as e:
            raise _grpc_error(e) from e

    def server_stream(self, service, method, request):
        try:
            yield from self._callable(service, method, "unary_stream")(
                request, metadata=self._metadata)
        except Exception as e:
            raise _grpc_error(e) from e

    def bidi(self, service, method, requests):
        try:
            yield from self._callable(service, method, "stream_stream")(
                iter(requests), metadata=self._metadata)
        except Exception as e:
            raise _grpc_error(e) from e

    def close(self):
        self._channel.close()


class AsyncGrpcTransport:
    def __init__(self, endpoint: str, proof: str | None = None,
                 descriptor_path=None):
        try:
            import grpc
        except ImportError as e:  # pragma: no cover
            raise fail("unavailable", "no-grpcio",
                       "grpcio is not installed: pip install branchbox") from e
        self._grpc = grpc
        ep = parse_endpoint(endpoint)
        self.endpoint = ep
        self._pool = _descriptor_pool(descriptor_path)
        creds = grpc.ssl_channel_credentials() if ep.tls else None
        self._channel = (grpc.aio.secure_channel(ep.target, creds) if ep.tls
                         else grpc.aio.insecure_channel(ep.target))
        self._metadata = (("authorization", f"Bearer {proof}"),) if proof else ()

    def _callable(self, service, method, kind):
        req_cls, res_cls = _message_classes(self._pool, service, method)
        path = f"/{SERVICE_PACKAGES[service]}.{service}/{method}"
        fn = getattr(self._channel, kind)
        return fn(path, request_serializer=lambda d: _from_wire(req_cls, d).SerializeToString(),
                  response_deserializer=lambda b: _to_wire(res_cls.FromString(b)))

    async def unary(self, service, method, request):
        try:
            return await self._callable(service, method, "unary_unary")(
                request, metadata=self._metadata)
        except Exception as e:
            raise _grpc_error(e) from e

    async def server_stream(self, service, method, request):
        try:
            async for item in self._callable(service, method, "unary_stream")(
                    request, metadata=self._metadata):
                yield item
        except Exception as e:
            raise _grpc_error(e) from e

    async def bidi(self, service, method, requests):
        async def gen():
            async for r in requests:
                yield r
        try:
            async for item in self._callable(service, method, "stream_stream")(
                    gen(), metadata=self._metadata):
                yield item
        except Exception as e:
            raise _grpc_error(e) from e

    async def close(self):
        await self._channel.close()
