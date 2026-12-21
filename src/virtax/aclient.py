"""Async client (grpc.aio), same namespaces as the sync client for the
core surface. Request building/parsing is shared with client.py."""
from __future__ import annotations

import asyncio
import time

from .anamespaces import (AsyncAccess, AsyncCertificates, AsyncCluster,
                          AsyncEvents, AsyncGateways, AsyncGuestServices,
                          AsyncHosts, AsyncHostServices, AsyncIssuers,
                          AsyncNodes, AsyncPorts, AsyncRanges,
                          AsyncRegistryCredentials, AsyncSecrets,
                          AsyncUsageReports, AsyncZones)
from .client import _as_bytes, _path_bytes
from .convert import (block_device, create_machine_request, describing,
                      device_in, egress_in, enum_value, matching, net_device)
from .errors import fail
from .ids import ref
from .models import Disk, ExecResult, FsEntry, Image, Machine, Network, Point
from .transport import AsyncGrpcTransport, AsyncTransport, resolve_options


class AsyncNetworks:
    def __init__(self, t): self._t = t

    async def create(self, *, range=None, name=None, labels=None, tags=None):
        req = {**describing(name, labels, tags)}
        if range is not None:
            req["range"] = range
        return Network.from_wire(await self._t.unary("Network", "Create", req))

    async def get(self, network):
        return Network.from_wire(await self._t.unary(
            "Network", "Get", {"network": ref(network)}))

    async def list(self, *, name=None, labels=None, tags=None):
        ans = await self._t.unary("Network", "List", matching(name, labels, tags))
        return [Network.from_wire(w) for w in ans.get("networks") or []]

    async def remove(self, network):
        await self._t.unary("Network", "Remove", {"network": ref(network)})


class AsyncDisks:
    def __init__(self, t): self._t = t

    async def ready(self, disk):
        wire = await self._t.unary("Disk", "Ready", {"disk": ref(disk)})
        if wire.get("failed"):
            raise fail("unavailable", "not-made", wire["failed"])
        return Disk.from_wire(wire)

    async def create(self, *, size, name=None, labels=None, tags=None, wait=False):
        disk = Disk.from_wire(await self._t.unary("Disk", "Create", {
            "size": size, **describing(name, labels, tags)}))
        return await self.ready(disk) if wait else disk

    async def copy(self, disk, *, name=None, labels=None, tags=None, wait=False):
        made = Disk.from_wire(await self._t.unary("Disk", "Copy", {
            "disk": ref(disk), **describing(name, labels, tags)}))
        return await self.ready(made) if wait else made

    async def from_image(self, image, *, architecture=None, name=None,
                         labels=None, tags=None, wait=False):
        req = {"image": image, **describing(name, labels, tags)}
        if architecture is not None:
            req["architecture"] = enum_value(architecture, "architecture")
        made = Disk.from_wire(await self._t.unary("Disk", "FromImage", req))
        return await self.ready(made) if wait else made

    async def get(self, disk):
        return Disk.from_wire(await self._t.unary(
            "Disk", "Get", {"disk": ref(disk)}))

    async def list(self, *, name=None, labels=None, tags=None):
        ans = await self._t.unary("Disk", "List", matching(name, labels, tags))
        return [Disk.from_wire(w) for w in ans.get("disks") or []]

    async def remove(self, disk):
        await self._t.unary("Disk", "Remove", {"disk": ref(disk)})


class AsyncPoints:
    def __init__(self, t): self._t = t

    async def get(self, point):
        return Point.from_wire(await self._t.unary(
            "Point", "Get", {"point": ref(point)}))

    async def list(self, *, of=None, name=None, labels=None, tags=None):
        req = matching(name, labels, tags)
        if of is not None:
            req["of"] = ref(of)
        ans = await self._t.unary("Point", "List", req)
        return [Point.from_wire(w) for w in ans.get("points") or []]

    async def ready(self, point):
        p = Point.from_wire(await self._t.unary(
            "Point", "Ready", {"point": ref(point)}))
        if p.failed:
            raise fail("conflict", "point-failed", p.failed, point=p.id)
        return p

    async def remove(self, point):
        await self._t.unary("Point", "Remove", {"point": ref(point)})


class AsyncImages:
    def __init__(self, disks, points):
        self._disks, self._points = disks, points

    async def oci(self, from_, **options) -> Image:
        if isinstance(from_, str) and not from_.startswith("dsk_"):
            ready = await self._disks.ready(
                await self._disks.from_image(from_, **options))
        else:
            ready = await self._disks.ready(from_)
        return Image(kind="oci", disk=ready.id)

    async def point(self, point, *, disk=None) -> Image:
        ready = await self._points.ready(point)
        boot = ref(disk) if disk is not None else (
            await self._disks.ready(
                await self._disks.copy(ready.disks["boot"]))).id
        return Image(kind=ready.kind, disk=boot, point=ready.id)


class AsyncMachineFs:
    def __init__(self, t): self._t = t

    async def read(self, machine, path, *, user=None) -> bytes:
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if user:
            req["user"] = user
        chunks = []
        async for item in self._t.server_stream("Fs", "Read", req):
            if "bytes" in item:
                chunks.append(_as_bytes(item["bytes"]))
        return b"".join(chunks)

    async def write(self, machine, path, data, *, mode=None, user=None):
        raw = data.encode() if isinstance(data, str) else bytes(data)
        start = {"machine": ref(machine), "path": _path_bytes(path),
                 "size": len(raw)}
        if mode is not None:
            start["mode"] = mode
        if user:
            start["user"] = user

        async def requests():
            yield {"start": start}
            for i in range(0, len(raw), 65536):
                yield {"chunk": {"bytes": raw[i:i + 65536]}}
        entry = {}
        async for item in self._t.bidi("Fs", "Write", requests()):
            entry = item
        return FsEntry.from_wire(entry)

    async def stat(self, machine, path, *, user=None):
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if user:
            req["user"] = user
        return FsEntry.from_wire(await self._t.unary("Fs", "Stat", req))

    async def list(self, machine, path, *, user=None):
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if user:
            req["user"] = user
        return [FsEntry.from_wire(w)
                async for w in self._t.server_stream("Fs", "List", req)]


class AsyncMachines:
    block = staticmethod(block_device)
    net = staticmethod(net_device)

    def __init__(self, t, points):
        self._t, self._points = t, points
        self.fs = AsyncMachineFs(t)

    async def create(self, *, from_, wait=False, timeout=None, **options):
        machine = Machine.from_wire(await self._t.unary(
            "Machine", "Create", create_machine_request(from_=from_, **options)))
        return await self.until(machine, "running", timeout=timeout) if wait else machine

    async def get(self, machine):
        return Machine.from_wire(await self._t.unary(
            "Machine", "Get", {"machine": ref(machine)}))

    async def list(self, *, on=None, phase=None, kind=None, network=None,
                   disk=None, name=None, labels=None, tags=None):
        req = matching(name, labels, tags)
        if on is not None:
            req["on"] = on
        if phase is not None:
            req["phase"] = enum_value(phase, "phase")
        if kind is not None:
            req["kind"] = enum_value(kind, "kind")
        if network is not None:
            req["network"] = ref(network)
        if disk is not None:
            req["disk"] = ref(disk)
        ans = await self._t.unary("Machine", "List", req)
        return [Machine.from_wire(w) for w in ans.get("machines") or []]

    async def remove(self, machine, *, disks=None):
        ans = await self._t.unary("Machine", "Remove", {"machine": ref(machine)})
        left = list(ans.get("left") or [])
        removed = []
        if disks in ("boot", "all") and left:
            for d in (left[:1] if disks == "boot" else left):
                await self._t.unary("Disk", "Remove", {"disk": d})
                removed.append(d)
            left = [d for d in left if d not in removed]
        return {"removed": ans.get("removed", ref(machine)),
                "disks": removed, "left": left}

    async def _wanted(self, rpc, machine, extra=None, wait_phase=None, timeout=None):
        ans = await self._t.unary(
            "Machine", rpc, {"machine": ref(machine), **(extra or {})})
        return await self.until(machine, wait_phase, timeout=timeout) if wait_phase else ans

    async def start(self, machine, *, wait=False, timeout=None):
        return await self._wanted("Start", machine,
                                  wait_phase="running" if wait else None, timeout=timeout)

    async def stop(self, machine, *, force=None, grace=None, wait=False, timeout=None):
        extra = {}
        if force is not None:
            extra["force"] = force
        if grace is not None:
            extra["grace"] = grace
        return await self._wanted("Stop", machine, extra,
                                  wait_phase="stopped" if wait else None, timeout=timeout)

    async def pause(self, machine, *, wait=False, timeout=None):
        return await self._wanted("Pause", machine,
                                  wait_phase="paused" if wait else None, timeout=timeout)

    async def resume(self, machine, *, wait=False, timeout=None):
        return await self._wanted("Resume", machine,
                                  wait_phase="running" if wait else None, timeout=timeout)

    async def hibernate(self, machine, *, wait=False, timeout=None):
        return await self._wanted("Hibernate", machine,
                                  wait_phase="hibernated" if wait else None, timeout=timeout)

    async def wake(self, machine, *, wait=False, timeout=None):
        return await self._wanted("Wake", machine,
                                  wait_phase="running" if wait else None, timeout=timeout)

    async def capture(self, machine, *, name=None, labels=None, tags=None, wait=False):
        point = Point.from_wire(await self._t.unary("Machine", "Capture", {
            "machine": ref(machine), **describing(name, labels, tags)}))
        return await self._points.ready(point) if wait else point

    async def resize(self, machine, *, cpus=None, memory=None):
        req = {"machine": ref(machine)}
        if cpus is not None:
            req["cpus"] = cpus
        if memory is not None:
            req["memory"] = memory
        return Machine.from_wire(await self._t.unary("Machine", "Resize", req))

    async def set_egress(self, machine, net, egress):
        return Machine.from_wire(await self._t.unary("Machine", "Egress", {
            "machine": ref(machine), "net": net, "egress": egress_in(egress)}))

    async def until(self, machine, phase, *, timeout=None, poll_interval=0.25):
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            current = await self.get(machine)
            if current.phase == phase:
                return current
            if deadline is not None and time.monotonic() >= deadline:
                raise fail("unavailable", "timed-out",
                           f"machine {ref(machine)} did not reach {phase}")
            await asyncio.sleep(poll_interval)

    async def exec(self, machine, command, *, input=None, cwd=None, env=None,
                   user=None, timeout=None) -> ExecResult:
        exec_req = {"command": list(command)}
        if cwd is not None:
            exec_req["cwd"] = cwd
        if env is not None:
            exec_req["env"] = dict(env)
        if user is not None:
            exec_req["user"] = user
        if timeout is not None:
            exec_req["timeout"] = timeout

        async def requests():
            yield {"start": {"machine": ref(machine), "exec": exec_req}}
            if input is not None:
                yield {"typed": {"bytes": input.encode()
                                 if isinstance(input, str) else bytes(input)}}
            yield {"typed": {"end": True}}
        output, errors, code = [], [], 128
        async for item in self._t.bidi("Inside", "Exec", requests()):
            if "output" in item:
                output.append(_as_bytes(item["output"]))
            elif "errors" in item:
                errors.append(_as_bytes(item["errors"]))
            elif "exited" in item:
                exited = item["exited"] or {}
                code = int(exited["code"]) if "code" in exited else 128
        return ExecResult(code=code, output=b"".join(output),
                          errors=b"".join(errors))


class AsyncClient:
    def __init__(self, transport: AsyncTransport):
        self.transport = transport
        self.network = AsyncNetworks(transport)
        self.disk = AsyncDisks(transport)
        self.point = AsyncPoints(transport)
        self.image = AsyncImages(self.disk, self.point)
        self.machine = AsyncMachines(transport, self.point)
        self.range = AsyncRanges(transport)
        self.port = AsyncPorts(transport)
        self.gateway = AsyncGateways(transport)
        self.host = AsyncHosts(transport)
        self.zone = AsyncZones(transport)
        self.issuer = AsyncIssuers(transport)
        self.certificate = AsyncCertificates(transport)
        self.secret = AsyncSecrets(transport)
        self.registry_credential = AsyncRegistryCredentials(transport)
        self.registry = self.registry_credential
        self.guest_service = AsyncGuestServices(transport)
        self.host_service = AsyncHostServices(transport)
        self.access = AsyncAccess(transport)
        self.node = AsyncNodes(transport, self.machine)
        self.cluster = AsyncCluster(transport)
        self.events = AsyncEvents(transport)
        self.usage_reports = AsyncUsageReports(transport)
        self.usage = self.usage_reports

    async def wait_for_ready(self, thing):
        if isinstance(thing, Disk) or str(ref(thing)).startswith("dsk_"):
            return await self.disk.ready(thing)
        return await self.point.ready(thing)

    async def close(self):
        await self.transport.close()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.close()


def aconnect(endpoint=None, *, api_key=None, session=None,
             transport: AsyncTransport | None = None,
             descriptor_path=None) -> AsyncClient:
    if transport is not None:
        return AsyncClient(transport)
    endpoint, proof = resolve_options(endpoint, api_key, session)
    return AsyncClient(AsyncGrpcTransport(endpoint, proof, descriptor_path))
