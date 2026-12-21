"""Sync client. Namespace/method names mirror the TypeScript SDK
(snake_case): client.network / disk / point / image / machine (+ machine.fs).
One SDK call is one control-API call, except documented conveniences
(image.oci waits for ready, machine.until polls, exec collects a stream).
"""
from __future__ import annotations

import time
from typing import Iterable

from .convert import (block_device, create_machine_request, describing,
                      device_in, egress_in, enum_value, matching, net_device)
from .errors import fail
from .ids import checked, ref
from .models import Disk, ExecResult, FsEntry, Image, Machine, Network, Point
from .namespaces import (Access, Certificates, Cluster, Events, Gateways,
                         GuestServices, Hosts, HostServices, Issuers, Nodes,
                         Ports, Ranges, RegistryCredentials, Secrets,
                         UsageReports, Zones)
from .transport import GrpcTransport, Transport, resolve_options


def _path_bytes(path) -> bytes:
    return path if isinstance(path, (bytes, bytearray)) else str(path).encode()


class Networks:
    def __init__(self, t: Transport):
        self._t = t

    def create(self, *, range=None, extern=None, name=None, labels=None, tags=None):
        req = {**describing(name, labels, tags)}
        if range is not None:
            req["range"] = range
        if extern is not None:
            req["extern"] = extern
        return Network.from_wire(self._t.unary("Network", "Create", req))

    def get(self, network):
        return Network.from_wire(self._t.unary(
            "Network", "Get", {"network": checked("network", ref(network))}))

    def list(self, *, name=None, labels=None, tags=None):
        ans = self._t.unary("Network", "List", matching(name, labels, tags))
        return [Network.from_wire(w) for w in ans.get("networks") or []]

    def update(self, network, *, name=None, labels=None, tags=None, extern=None):
        req = {"network": ref(network), **describing(name, labels, tags)}
        if extern is not None:
            req["extern"] = extern
        return Network.from_wire(self._t.unary("Network", "Update", req))

    def members(self, network, machines: "Machines"):
        nid = ref(network)
        out = []
        for m in machines.list(network=nid):
            for d in m.devices:
                net = d.get("net") or {}
                if net.get("network") == nid and net.get("address"):
                    ip = net["address"]
                    mac = ":".join(["02", "00"] + [
                        f"{int(p):02x}" for p in ip.split(".")])
                    out.append({"machine": m.id, "net": net.get("name", ""),
                                "ip": ip, "mac": mac})
        return out

    def remove(self, network):
        self._t.unary("Network", "Remove", {"network": ref(network)})


class Disks:
    def __init__(self, t: Transport):
        self._t = t

    def _waited(self, wire, wait):
        disk = Disk.from_wire(wire)
        return self.ready(disk) if wait else disk

    def ready(self, disk):
        """Disk.Ready: the API itself waits; a failed disk raises not-made."""
        wire = self._t.unary("Disk", "Ready", {"disk": ref(disk)})
        if wire.get("failed"):
            raise fail("unavailable", "not-made", wire["failed"])
        return Disk.from_wire(wire)

    def create(self, *, size, name=None, labels=None, tags=None, wait=False):
        return self._waited(self._t.unary("Disk", "Create", {
            "size": size, **describing(name, labels, tags)}), wait)

    def copy(self, disk, *, name=None, labels=None, tags=None, wait=False):
        return self._waited(self._t.unary("Disk", "Copy", {
            "disk": ref(disk), **describing(name, labels, tags)}), wait)

    def from_image(self, image, *, credentials=None, architecture=None,
                   name=None, labels=None, tags=None, wait=False):
        req = {"image": image, **describing(name, labels, tags)}
        if architecture is not None:
            req["architecture"] = enum_value(architecture, "architecture")
        if isinstance(credentials, str) or hasattr(credentials, "id"):
            req["credential"] = ref(credentials)
        elif credentials is not None:
            pw = credentials["password"]
            req["credentials"] = {"username": credentials["username"],
                                  **({"text": pw} if isinstance(pw, str)
                                     else {"secret": pw})}
        return self._waited(self._t.unary("Disk", "FromImage", req), wait)

    def from_url(self, url, *, name=None, labels=None, tags=None, wait=False):
        return self._waited(self._t.unary("Disk", "FromUrl", {
            "url": url, **describing(name, labels, tags)}), wait)

    def grow(self, disk, *, size):
        return Disk.from_wire(self._t.unary(
            "Disk", "Grow", {"disk": ref(disk), "size": size}))

    def get(self, disk):
        return Disk.from_wire(self._t.unary(
            "Disk", "Get", {"disk": checked("disk", ref(disk))}))

    def list(self, *, frozen=None, unused=None, name=None, labels=None, tags=None):
        req = matching(name, labels, tags)
        if frozen is not None:
            req["frozen"] = frozen
        if unused is not None:
            req["unused"] = unused
        ans = self._t.unary("Disk", "List", req)
        return [Disk.from_wire(w) for w in ans.get("disks") or []]

    def update(self, disk, *, name=None, labels=None, tags=None):
        return Disk.from_wire(self._t.unary("Disk", "Update", {
            "disk": ref(disk), **describing(name, labels, tags)}))

    def pin(self, disk, *, on=None):
        return Disk.from_wire(self._t.unary(
            "Disk", "Pin", {"disk": ref(disk), "on": list(on or [])}))

    def unpin(self, disk):
        return Disk.from_wire(self._t.unary(
            "Disk", "Unpin", {"disk": ref(disk)}))

    def remove(self, disk):
        self._t.unary("Disk", "Remove", {"disk": ref(disk)})


class Points:
    def __init__(self, t: Transport):
        self._t = t

    def get(self, point):
        return Point.from_wire(self._t.unary(
            "Point", "Get", {"point": checked("point", ref(point))}))

    def list(self, *, of=None, name=None, labels=None, tags=None):
        req = matching(name, labels, tags)
        if of is not None:
            req["of"] = ref(of)
        ans = self._t.unary("Point", "List", req)
        return [Point.from_wire(w) for w in ans.get("points") or []]

    def update(self, point, *, name=None, labels=None, tags=None):
        return Point.from_wire(self._t.unary("Point", "Update", {
            "point": ref(point), **describing(name, labels, tags)}))

    def ready(self, point):
        wire = self._t.unary("Point", "Ready", {"point": ref(point)})
        p = Point.from_wire(wire)
        if p.failed:
            raise fail("conflict", "point-failed", p.failed, point=p.id)
        return p

    def pin(self, point, *, on=None):
        return Point.from_wire(self._t.unary(
            "Point", "Pin", {"point": ref(point), "on": list(on or [])}))

    def unpin(self, point):
        return Point.from_wire(self._t.unary(
            "Point", "Unpin", {"point": ref(point)}))

    def remove(self, point):
        self._t.unary("Point", "Remove", {"point": ref(point)})


class Images:
    def __init__(self, t: Transport, disks: Disks, points: Points):
        self._t, self._disks, self._points = t, disks, points

    def oci(self, from_, **options) -> Image:
        """OCI reference -> ready disk image; or a disk -> its image."""
        if isinstance(from_, str) and not from_.startswith("dsk_"):
            made = self._disks.from_image(from_, **options)
            ready = self._disks.ready(made)
        else:
            ready = self._disks.ready(from_)
        says = ready.raw.get("says") or {}
        return Image(kind="oci", disk=ready.id, reference=says.get("image"),
                     digest=says.get("digest"),
                     defaults={"command": says.get("command") or [],
                               "args": says.get("args") or [],
                               "env": says.get("env") or {}})

    def efi(self, from_, **options) -> Image:
        if isinstance(from_, dict) and "url" in from_:
            made = self._disks.from_url(from_["url"], **options)
            return Image(kind="efi", disk=self._disks.ready(made).id)
        return Image(kind="efi", disk=ref(from_))

    def point(self, point, *, disk=None) -> Image:
        """Wait for the point, copy its boot disk (unless given), and answer
        what machine.create(from_=...) takes to carry on from the point."""
        ready = self._points.ready(point)
        boot = ref(disk) if disk is not None else self._disks.ready(
            self._disks.copy(ready.disks["boot"])).id
        return Image(kind=ready.kind, disk=boot, point=ready.id)


class MachineFs:
    def __init__(self, t: Transport):
        self._t = t

    def read(self, machine, path, *, offset=None, length=None, user=None) -> bytes:
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if offset is not None:
            req["offset"] = offset
        if length is not None:
            req["length"] = length
        if user is not None:
            req["user"] = user
        chunks = []
        for item in self._t.server_stream("Fs", "Read", req):
            if "bytes" in item:
                b = item["bytes"]
                chunks.append(b if isinstance(b, (bytes, bytearray))
                              else _b64(b))
        return b"".join(bytes(c) for c in chunks)

    def read_text(self, machine, path, **kw) -> str:
        return self.read(machine, path, **kw).decode()

    def write(self, machine, path, data, *, mode=None, user=None) -> FsEntry:
        raw = data.encode() if isinstance(data, str) else bytes(data)
        start = {"machine": ref(machine), "path": _path_bytes(path),
                 "size": len(raw)}
        if mode is not None:
            start["mode"] = mode
        if user is not None:
            start["user"] = user
        requests = [{"start": start}] + [
            {"chunk": {"bytes": raw[i:i + 65536]}}
            for i in range(0, len(raw), 65536)] or [{"start": start}]
        entry = None
        for item in self._t.bidi("Fs", "Write", requests):
            entry = item
        return FsEntry.from_wire(entry or {})

    def stat(self, machine, path, *, user=None) -> FsEntry:
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if user:
            req["user"] = user
        return FsEntry.from_wire(self._t.unary("Fs", "Stat", req))

    def exists(self, machine, path, *, user=None) -> bool:
        from .errors import VirtaxError
        try:
            self.stat(machine, path, user=user)
            return True
        except VirtaxError as e:
            if e.cls == "missing":
                return False
            raise

    def list(self, machine, path, *, user=None) -> list[FsEntry]:
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if user:
            req["user"] = user
        return [FsEntry.from_wire(w)
                for w in self._t.server_stream("Fs", "List", req)]

    def mkdir(self, machine, path, *, mode=None, user=None):
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if mode is not None:
            req["mode"] = mode
        if user:
            req["user"] = user
        self._t.unary("Fs", "Mkdir", req)

    def remove(self, machine, path, *, recursive=None, user=None):
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if recursive is not None:
            req["recursive"] = recursive
        if user:
            req["user"] = user
        self._t.unary("Fs", "Remove", req)

    def rename(self, machine, from_path, to_path, *, overwrite=None, user=None):
        req = {"machine": ref(machine), "from": _path_bytes(from_path),
               "to": _path_bytes(to_path)}
        if overwrite is not None:
            req["overwrite"] = overwrite
        if user:
            req["user"] = user
        return FsEntry.from_wire(self._t.unary("Fs", "Rename", req))

    def realpath(self, machine, path, *, user=None) -> str:
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if user:
            req["user"] = user
        ans = self._t.unary("Fs", "Realpath", req)
        p = ans.get("path", b"")
        return p.decode(errors="surrogateescape") if isinstance(p, (bytes, bytearray)) else _b64(p).decode(errors="surrogateescape")


def _b64(value) -> bytes:
    import base64
    return base64.b64decode(value) if isinstance(value, str) else bytes(value)


class Machines:
    block = staticmethod(block_device)
    net = staticmethod(net_device)

    def __init__(self, t: Transport, points: Points):
        self._t, self._points = t, points
        self.fs = MachineFs(t)

    def create(self, *, from_, wait=False, timeout=None, **options) -> Machine:
        req = create_machine_request(from_=from_, **options)
        machine = Machine.from_wire(self._t.unary("Machine", "Create", req))
        return self.until(machine, "running", timeout=timeout) if wait else machine

    def get(self, machine):
        return Machine.from_wire(self._t.unary(
            "Machine", "Get", {"machine": checked("machine", ref(machine))}))

    def list(self, *, on=None, phase=None, kind=None, network=None, disk=None,
             name=None, labels=None, tags=None):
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
        ans = self._t.unary("Machine", "List", req)
        return [Machine.from_wire(w) for w in ans.get("machines") or []]

    def update(self, machine, *, name=None, labels=None, tags=None):
        return Machine.from_wire(self._t.unary("Machine", "Update", {
            "machine": ref(machine), **describing(name, labels, tags)}))

    def remove(self, machine, *, disks=None):
        """Remove the machine; optionally its boot/all block disks after."""
        ans = self._t.unary("Machine", "Remove", {"machine": ref(machine)})
        left = list(ans.get("left") or [])
        removed_disks = []
        if disks in ("boot", "all") and left:
            targets = left[:1] if disks == "boot" else left
            for d in targets:
                self._t.unary("Disk", "Remove", {"disk": d})
                removed_disks.append(d)
            left = [d for d in left if d not in removed_disks]
        return {"removed": ans.get("removed", ref(machine)),
                "disks": removed_disks, "left": left}

    def _wanted(self, rpc, machine, extra=None, wait_phase=None, timeout=None):
        req = {"machine": ref(machine), **(extra or {})}
        ans = self._t.unary("Machine", rpc, req)
        if wait_phase:
            return self.until(machine, wait_phase, timeout=timeout)
        return ans

    def start(self, machine, *, wait=False, timeout=None):
        return self._wanted("Start", machine,
                            wait_phase="running" if wait else None, timeout=timeout)

    def stop(self, machine, *, force=None, grace=None, wait=False, timeout=None):
        extra = {}
        if force is not None:
            extra["force"] = force
        if grace is not None:
            extra["grace"] = grace
        return self._wanted("Stop", machine, extra,
                            wait_phase="stopped" if wait else None, timeout=timeout)

    def restart(self, machine, *, force=None, grace=None, timeout=None):
        self.stop(machine, force=force, grace=grace, wait=True, timeout=timeout)
        return self.start(machine, wait=True, timeout=timeout)

    def pause(self, machine, *, wait=False, timeout=None):
        return self._wanted("Pause", machine,
                            wait_phase="paused" if wait else None, timeout=timeout)

    def resume(self, machine, *, wait=False, timeout=None):
        return self._wanted("Resume", machine,
                            wait_phase="running" if wait else None, timeout=timeout)

    def hibernate(self, machine, *, wait=False, timeout=None):
        return self._wanted("Hibernate", machine,
                            wait_phase="hibernated" if wait else None, timeout=timeout)

    def wake(self, machine, *, wait=False, timeout=None):
        return self._wanted("Wake", machine,
                            wait_phase="running" if wait else None, timeout=timeout)

    def capture(self, machine, *, name=None, labels=None, tags=None, wait=False):
        point = Point.from_wire(self._t.unary("Machine", "Capture", {
            "machine": ref(machine), **describing(name, labels, tags)}))
        return self._points.ready(point) if wait else point

    def move(self, machine, *, to=None, held_still_at_most=None):
        req = {"machine": ref(machine)}
        if to is not None:
            req["to"] = to
        if held_still_at_most is not None:
            req["held_still_at_most"] = held_still_at_most
        return Machine.from_wire(self._t.unary("Machine", "Move", req))

    def back(self, machine, *, silent=None):
        req = {"machine": ref(machine)}
        if silent is not None:
            req["silent"] = silent
        return Machine.from_wire(self._t.unary("Machine", "Back", req))

    def resize(self, machine, *, cpus=None, memory=None):
        req = {"machine": ref(machine)}
        if cpus is not None:
            req["cpus"] = cpus
        if memory is not None:
            req["memory"] = memory
        return Machine.from_wire(self._t.unary("Machine", "Resize", req))

    def add_device(self, machine, device):
        return Machine.from_wire(self._t.unary("Machine", "Plug", {
            "machine": ref(machine), "device": device_in(device)}))

    def add_block(self, machine, *, disk, name="data", mount_at=None):
        return self.add_device(machine, block_device(disk, name, mount_at))

    def add_net(self, machine, *, network, name="main", ip=None, egress=None,
                names=None):
        return self.add_device(
            machine, net_device(network, name, ip, egress, names))

    def remove_device(self, machine, name):
        return Machine.from_wire(self._t.unary("Machine", "Unplug", {
            "machine": ref(machine), "name": name}))

    def set_egress(self, machine, net, egress):
        return Machine.from_wire(self._t.unary("Machine", "Egress", {
            "machine": ref(machine), "net": net, "egress": egress_in(egress)}))

    def set_names(self, machine, net, names):
        return Machine.from_wire(self._t.unary("Machine", "Names", {
            "machine": ref(machine), "net": net, "names": list(names)}))

    def until(self, machine, phase, *, timeout=None, poll_interval=0.25):
        """Poll until phase. TS follows cluster events; polling is the
        documented fallback until Events.Watch lands (see ARCHITECTURE)."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            current = self.get(machine)
            if current.phase == phase:
                return current
            if deadline is not None and time.monotonic() >= deadline:
                raise fail("unavailable", "timed-out",
                           f"machine {ref(machine)} did not reach {phase} "
                           f"(phase={current.phase} wanted={current.wanted})")
            time.sleep(poll_interval)

    def exec(self, machine, command: Iterable[str], *, input=None, cwd=None,
             env=None, user=None, timeout=None, keep=None, as_=None) -> ExecResult:
        exec_req: dict = {"command": list(command)}
        if cwd is not None:
            exec_req["cwd"] = cwd
        if env is not None:
            exec_req["env"] = dict(env)
        if user is not None:
            exec_req["user"] = user
        if timeout is not None:
            exec_req["timeout"] = timeout
        if keep is not None:
            exec_req["keep"] = keep
        if as_ is not None:
            exec_req["as"] = as_
        requests = [{"start": {"machine": ref(machine), "exec": exec_req}}]
        if input is not None:
            data = input.encode() if isinstance(input, str) else bytes(input)
            requests.append({"typed": {"bytes": data}})
        requests.append({"typed": {"end": True}})
        output, errors, code = [], [], 128
        for item in self._t.bidi("Inside", "Exec", requests):
            if "output" in item:
                output.append(_as_bytes(item["output"]))
            elif "errors" in item:
                errors.append(_as_bytes(item["errors"]))
            elif "exited" in item:
                exited = item["exited"] or {}
                code = int(exited["code"]) if "code" in exited else 128
        return ExecResult(code=code, output=b"".join(output),
                          errors=b"".join(errors))

    def logs(self, machine, *, follow=None, tail=None):
        req = {"machine": ref(machine)}
        if follow is not None:
            req["follow"] = follow
        if tail is not None:
            req["tail"] = tail
        yield from self._t.server_stream("Inside", "Logs", req)


def _as_bytes(v) -> bytes:
    return bytes(v) if isinstance(v, (bytes, bytearray)) else _b64(v)


class Client:
    def __init__(self, transport: Transport):
        self.transport = transport
        self.network = Networks(transport)
        self.disk = Disks(transport)
        self.point = Points(transport)
        self.image = Images(transport, self.disk, self.point)
        self.machine = Machines(transport, self.point)
        self.range = Ranges(transport)
        self.port = Ports(transport)
        self.gateway = Gateways(transport)
        self.host = Hosts(transport)
        self.zone = Zones(transport)
        self.issuer = Issuers(transport)
        self.certificate = Certificates(transport)
        self.secret = Secrets(transport)
        self.registry_credential = RegistryCredentials(transport)
        self.registry = self.registry_credential
        self.guest_service = GuestServices(transport)
        self.host_service = HostServices(transport)
        self.access = Access(transport)
        self.node = Nodes(transport, self.machine)
        self.cluster = Cluster(transport)
        self.events = Events(transport)
        self.usage_reports = UsageReports(transport)
        self.usage = self.usage_reports

    def wait_for_ready(self, thing):
        if isinstance(thing, Disk) or str(ref(thing)).startswith("dsk_"):
            return self.disk.ready(thing)
        return self.point.ready(thing)

    def close(self):
        self.transport.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def connect(endpoint=None, *, api_key=None, session=None,
            transport: Transport | None = None, descriptor_path=None) -> Client:
    if transport is not None:
        return Client(transport)
    endpoint, proof = resolve_options(endpoint, api_key, session)
    return Client(GrpcTransport(endpoint, proof, descriptor_path))
