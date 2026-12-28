"""Async client (grpc.aio), same namespaces as the sync client for the
core surface. Request building/parsing is shared with client.py."""
from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass

from .anamespaces import (AsyncAccess, AsyncCertificates, AsyncCluster,
                          AsyncEvents, AsyncGateways, AsyncGuestServices,
                          AsyncHosts, AsyncHostServices, AsyncIssuers, AsyncLicenses,
                          AsyncNodes, AsyncPorts, AsyncRanges,
                          AsyncRegistryCredentials, AsyncSecrets,
                          AsyncUsageReports, AsyncZones)
from .client import (_as_bytes, _boot_disk_id, _bounded_str, _positive_int,
                     _check_disk_size, _deadline, _exec_spec, _hostname,
                     _image_ref_in, _ip_str, _path_bytes, _remove_targets,
                     _str_list, _strict_bool, _url_in)
from .convert import (block_device, bytes_in, create_machine_request,
                      describing,
                      device_in, egress_in, enum_value, environment_in,
                      environment_out, matching, net_device, services_in,
                      services_out)
from .errors import VirtaxError, fail
from .ids import checked, ref
from .models import (Disk, ExecResult, FsEntry, Image, Machine,
                     MoveProgress, Network, Point, judged)
from .streams import AsyncDuplex, AsyncGuestChannel, AsyncProcess
from .transport import AsyncGrpcTransport, AsyncTransport, resolve_options


class AsyncNetworks:
    def __init__(self, t): self._t = t

    async def create(self, *, range=None, extern=None, name=None,
                     labels=None, tags=None):
        req = {**describing(name, labels, tags)}
        if range is not None:
            from .convert import _cidr
            req["range"] = str(_cidr(range, "network range"))
        if extern is not None:
            if not isinstance(extern, dict) or len(extern) > 32:
                raise ValueError("extern must be a dict of at most 32 entries")
            req["extern"] = extern
        return Network.from_wire(await self._t.unary("Network", "Create", req))

    async def get(self, network):
        return Network.from_wire(await self._t.unary(
            "Network", "Get", {"network": checked("network", ref(network))}))

    async def list(self, *, name=None, labels=None, tags=None):
        ans = await self._t.unary("Network", "List", matching(name, labels, tags))
        return [Network.from_wire(w) for w in ans.get("networks") or []]

    async def update(self, network, *, name=None, labels=None, tags=None,
                     extern=None):
        req = {"network": ref(network), **describing(name, labels, tags)}
        if extern is not None:
            if not isinstance(extern, dict) or len(extern) > 32:
                raise ValueError("extern must be a dict of at most 32 entries")
            req["extern"] = extern
        return Network.from_wire(await self._t.unary("Network", "Update", req))

    async def members(self, network, machines):
        nid = ref(network)
        out = []
        for m in await machines.list(network=nid):
            for d in m.devices:
                net = d.get("net") if isinstance(d, dict) else None
                if isinstance(net, dict) and net.get("network") == nid \
                        and net.get("address"):
                    import ipaddress as _ipa
                    try:
                        addr = _ipa.ip_address(net["address"])
                    except (ValueError, TypeError):
                        continue
                    if addr.version != 4:
                        continue
                    ip = str(addr)
                    mac = ":".join(["02", "00"] + [
                        f"{part:02x}" for part in addr.packed])
                    out.append({"machine": m.id, "net": net.get("name", ""),
                                "ip": ip, "mac": mac})
        return out

    async def remove(self, network):
        await self._t.unary("Network", "Remove", {"network": ref(network)})


class AsyncDisks:
    def __init__(self, t): self._t = t

    async def ready(self, disk, *, timeout=None, poll_interval=2.0):
        """Poll Disk.Get until ready/failed (see sync Disks.ready:
        one Disk.Ready unary is a server-side pull wait a per-RPC
        timeout must not cap)."""
        deadline, poll_interval = _deadline(timeout, poll_interval)
        while True:
            current = await self.get(disk)
            if current.raw.get("failed"):
                raise fail("unavailable", "not-made",
                           current.raw["failed"])
            if current.ready:
                return current
            if deadline is not None and time.monotonic() >= deadline:
                raise fail("unavailable", "timed-out",
                           f"disk {ref(disk)} not ready "
                           f"(waiting={current.waiting})")
            await asyncio.sleep(poll_interval)

    async def create(self, *, size, name=None, labels=None, tags=None, wait=False):
        disk = Disk.from_wire(await self._t.unary("Disk", "Create", {
            "size": _check_disk_size(size),
            **describing(name, labels, tags)}))
        _strict_bool(wait, 'wait')
        return await self.ready(disk) if wait else disk

    async def copy(self, disk, *, name=None, labels=None, tags=None, wait=False):
        made = Disk.from_wire(await self._t.unary("Disk", "Copy", {
            "disk": ref(disk), **describing(name, labels, tags)}))
        _strict_bool(wait, 'wait')
        return await self.ready(made) if wait else made

    async def from_image(self, image, *, credentials=None, architecture=None,
                         name=None, labels=None, tags=None, wait=False):
        req = {"image": _image_ref_in(image),
               **describing(name, labels, tags)}
        if architecture is not None:
            req["architecture"] = enum_value(architecture, "architecture")
        if isinstance(credentials, str) or hasattr(credentials, "id"):
            req["credential"] = ref(credentials)
        elif credentials is not None:
            if not isinstance(credentials, dict) \
                    or set(credentials) != {"username", "password"}:
                raise ValueError(
                    "credentials must be exactly {username, password}")
            from .convert import password_in
            req["credentials"] = {
                "username": _bounded_str(credentials["username"],
                                         "registry username"),
                **password_in(credentials["password"])}
        made = Disk.from_wire(await self._t.unary("Disk", "FromImage", req))
        _strict_bool(wait, 'wait')
        return await self.ready(made) if wait else made

    async def from_url(self, url, *, name=None, labels=None, tags=None,
                       wait=False):
        made = Disk.from_wire(await self._t.unary("Disk", "FromUrl", {
            "url": _url_in(url), **describing(name, labels, tags)}))
        _strict_bool(wait, 'wait')
        return await self.ready(made) if wait else made

    async def grow(self, disk, *, size):
        return Disk.from_wire(await self._t.unary(
            "Disk", "Grow",
            {"disk": ref(disk), "size": _check_disk_size(size)}))

    async def get(self, disk):
        return Disk.from_wire(await self._t.unary(
            "Disk", "Get", {"disk": checked("disk", ref(disk))}))

    async def list(self, *, frozen=None, unused=None, name=None,
                   labels=None, tags=None):
        req = matching(name, labels, tags)
        if frozen is not None:
            req["frozen"] = _strict_bool(frozen, "frozen")
        if unused is not None:
            req["unused"] = _strict_bool(unused, "unused")
        ans = await self._t.unary("Disk", "List", req)
        return [Disk.from_wire(w) for w in ans.get("disks") or []]

    async def update(self, disk, *, name=None, labels=None, tags=None):
        return Disk.from_wire(await self._t.unary("Disk", "Update", {
            "disk": ref(disk), **describing(name, labels, tags)}))

    async def pin(self, disk, *, on=None):
        return Disk.from_wire(await self._t.unary(
            "Disk", "Pin", {"disk": ref(disk),
                            "on": _str_list([] if on is None else on, "on (node names)",
                                            max_items=256)}))

    async def unpin(self, disk):
        return Disk.from_wire(await self._t.unary(
            "Disk", "Unpin", {"disk": ref(disk)}))

    async def remove(self, disk):
        await self._t.unary("Disk", "Remove", {"disk": ref(disk)})


class AsyncPoints:
    def __init__(self, t): self._t = t

    async def get(self, point):
        return Point.from_wire(await self._t.unary(
            "Point", "Get", {"point": checked("point", ref(point))}))

    async def list(self, *, of=None, name=None, labels=None, tags=None):
        req = matching(name, labels, tags)
        if of is not None:
            req["of"] = ref(of)
        ans = await self._t.unary("Point", "List", req)
        return [Point.from_wire(w) for w in ans.get("points") or []]

    async def ready(self, point, *, timeout=None, poll_interval=2.0):
        """Poll Point.Get until ready/failed (see sync Points.ready)."""
        deadline, poll_interval = _deadline(timeout, poll_interval)
        while True:
            current = await self.get(point)
            if current.failed:
                raise fail("conflict", "point-failed", current.failed,
                           point=current.id)
            if current.ready:
                return current
            if deadline is not None and time.monotonic() >= deadline:
                raise fail("unavailable", "timed-out",
                           f"point {ref(point)} not ready")
            await asyncio.sleep(poll_interval)

    async def update(self, point, *, name=None, labels=None, tags=None):
        return Point.from_wire(await self._t.unary("Point", "Update", {
            "point": ref(point), **describing(name, labels, tags)}))

    async def pin(self, point, *, on=None):
        return Point.from_wire(await self._t.unary(
            "Point", "Pin", {"point": ref(point),
                             "on": _str_list([] if on is None else on, "on (node names)",
                                             max_items=256)}))

    async def unpin(self, point):
        return Point.from_wire(await self._t.unary(
            "Point", "Unpin", {"point": ref(point)}))

    async def remove(self, point):
        await self._t.unary("Point", "Remove", {"point": ref(point)})


class AsyncImages:
    def __init__(self, disks, points):
        self._disks, self._points = disks, points

    async def oci(self, from_, *, timeout=None, **options) -> Image:
        _deadline(timeout)
        if isinstance(from_, str) and not from_.startswith("dsk_"):
            ready = await self._disks.ready(
                await self._disks.from_image(from_, **options),
                timeout=timeout)
        else:
            ready = await self._disks.ready(from_, timeout=timeout)
        says = ready.raw.get("says")
        if not isinstance(says, dict):
            says = {}
        return Image(kind="oci", disk=ready.id, reference=says.get("image"),
                     digest=says.get("digest"),
                     defaults={"command": says.get("command") or [],
                               "args": says.get("args") or [],
                               "env": says.get("env") or {}})

    async def efi(self, from_, *, timeout=None, **options) -> Image:
        _deadline(timeout)
        if isinstance(from_, dict):
            if set(from_) != {"url"}:
                raise ValueError("efi dict source must be exactly {'url': ...}")
            made = await self._disks.from_url(from_["url"], **options)
            return Image(kind="efi", disk=(
                await self._disks.ready(made, timeout=timeout)).id)
        return Image(kind="efi", disk=ref(from_))

    async def point(self, point, *, disk=None, timeout=None) -> Image:
        _deadline(timeout)
        ready = await self._points.ready(point, timeout=timeout)
        if disk is None and not (ready.disks or {}).get("boot"):
            raise fail("invalid", "no-boot-disk",
                       f"point {ready.id} has no boot disk to copy")
        boot = ref(disk) if disk is not None else (
            await self._disks.ready(
                await self._disks.copy(ready.disks["boot"]),
                timeout=timeout)).id
        return Image(kind=ready.kind, disk=boot, point=ready.id)


class AsyncMachineFs:
    def __init__(self, t): self._t = t

    async def read_stream(self, machine, path, *, offset=None, length=None,
                          user=None):
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        for field_name, value in (("offset", offset), ("length", length)):
            if value is not None:
                if isinstance(value, bool) or not isinstance(value, int) \
                        or value < 0:
                    raise ValueError(f"{field_name} must be an int >= 0")
                req[field_name] = value
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
        received = 0
        ended = False
        async for item in self._t.server_stream("Fs", "Read", req):
            if not isinstance(item, dict):
                raise fail("unavailable", "bad-response",
                           "file stream item is not an object")
            if "bytes" in item:
                chunk = _as_bytes(item["bytes"])
                received += len(chunk)
                if length is not None and received > length:
                    raise fail("unavailable", "too-large",
                               "file stream sent more than the "
                               "requested length",
                               received=received, length=length)
                yield chunk
            elif "end" in item:
                ended = True
                end = item["end"] if isinstance(item["end"], dict) else {}
                sent = end.get("sent", received)
                if isinstance(sent, bool) or not isinstance(sent, int) \
                        or sent != received:
                    raise fail("unavailable", "cut-short",
                               "the file stream ended early",
                               sent=sent, received=received)
        if not ended:
            raise fail("unavailable", "cut-short",
                       "the file stream ended without its end marker",
                       received=received)

    async def read(self, machine, path, *, offset=None, length=None,
                   user=None, max_bytes=64 * 1024 * 1024) -> bytes:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) \
                or max_bytes < 0:
            raise ValueError("max_bytes must be an int >= 0")
        chunks, total = [], 0
        async for chunk in self.read_stream(
                machine, path, offset=offset, length=length, user=user):
            total += len(chunk)
            if total > max_bytes:
                raise fail("unavailable", "too-large",
                           f"file over max_bytes={max_bytes}; "
                           "use read_stream", received=total)
            chunks.append(chunk)
        return b"".join(chunks)

    async def read_text(self, machine, path, **kw) -> str:
        return (await self.read(machine, path, **kw)).decode()

    async def exists(self, machine, path, *, user=None) -> bool:
        try:
            await self.stat(machine, path, user=user)
            return True
        except VirtaxError as error:
            if error.cls == "missing":
                return False
            raise

    async def write(self, machine, path, data, *, mode=None, user=None):
        raw = bytes_in(data, "file data")
        start = {"machine": ref(machine), "path": _path_bytes(path),
                 "size": len(raw)}
        if mode is not None:
            if isinstance(mode, bool) or not isinstance(mode, int) \
                    or not 0 <= mode <= 0o7777:
                raise ValueError("mode must be an int in 0..0o7777")
            start["mode"] = mode
        if user is not None:
            start["user"] = _bounded_str(user, "user", max_len=128)

        async def requests():
            yield {"start": start}
            for i in range(0, len(raw), 65536):
                yield {"chunk": {"bytes": raw[i:i + 65536]}}
        entry = None
        async for item in self._t.bidi("Fs", "Write", requests()):
            entry = item
        if not isinstance(entry, dict) or not entry:
            raise fail("unavailable", "bad-response",
                       "file write stream ended without an entry")
        return FsEntry.from_wire(entry)

    async def stat(self, machine, path, *, user=None):
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
        return FsEntry.from_wire(await self._t.unary("Fs", "Stat", req))

    async def list(self, machine, path, *, user=None):
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
        out = []
        async for w in self._t.server_stream("Fs", "List", req):
            if len(out) >= 100_000:
                raise fail("unavailable", "too-large",
                           "directory listing over 100000 entries")
            out.append(FsEntry.from_wire(w))
        return out

    async def mkdir(self, machine, path, *, mode=None, user=None):
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if mode is not None:
            if isinstance(mode, bool) or not isinstance(mode, int) \
                    or not 0 <= mode <= 0o7777:
                raise ValueError("mode must be an int in 0..0o7777")
            req["mode"] = mode
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
        await self._t.unary("Fs", "Mkdir", req)

    async def remove(self, machine, path, *, recursive=None, user=None):
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if recursive is not None:
            req["recursive"] = _strict_bool(recursive, "recursive")
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
        await self._t.unary("Fs", "Remove", req)

    async def rename(self, machine, from_path, to_path, *, overwrite=None,
                     user=None):
        req = {"machine": ref(machine), "from": _path_bytes(from_path),
               "to": _path_bytes(to_path)}
        if overwrite is not None:
            req["overwrite"] = _strict_bool(overwrite, "overwrite")
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
        return FsEntry.from_wire(await self._t.unary("Fs", "Rename", req))

    async def realpath(self, machine, path, *, user=None) -> str:
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
        ans = await self._t.unary("Fs", "Realpath", req)
        return _as_bytes(ans.get("path", b"")).decode(
            errors="surrogateescape")


class AsyncMachines:
    # block/net: constructors stay sync (existing surface); the TS state
    # lookup block(machine, name)/net(machine, name) returns a coroutine
    # to await. See client.Machines for the dispatch rule.
    def block(self, machine_or_disk, name="data", mount_at=None):
        if str(ref(machine_or_disk)).startswith("mch_") and mount_at is None:
            return self._device_state(machine_or_disk, "block", name)
        return block_device(machine_or_disk, name, mount_at)

    def net(self, machine_or_network, name=None, *, ip=None, egress=None,
            names=None):
        if name is not None and ip is None and egress is None \
                and names is None \
                and str(ref(machine_or_network)).startswith("mch_"):
            return self._device_state(machine_or_network, "net", name)
        return net_device(machine_or_network, name or "main", ip, egress,
                          names)

    async def _device_state(self, machine, kind, name):
        current = await self.get(machine)
        for device in current.devices:
            body = device.get(kind) if isinstance(device, dict) else None
            if body and body.get("name") == name:
                state = {"kind": kind, **body}
                if kind == "net" and body.get("address"):
                    import ipaddress as _ipa
                    try:
                        addr = _ipa.ip_address(body["address"])
                    except (ValueError, TypeError):
                        addr = None
                    if addr is not None and addr.version == 4:
                        state["mac"] = "02:00:" + ":".join(
                            f"{o:02x}" for o in addr.packed)
                return state
        raise fail("missing", "no-such-device",
                   f"the machine has no {kind} device named {name}",
                   name=name)

    def __init__(self, t, points):
        self._t, self._points = t, points
        self.fs = AsyncMachineFs(t)

    async def create(self, *, from_, wait=False, arrival=False,
                     timeout=None, **options):
        _strict_bool(wait, "wait"); _strict_bool(arrival, "arrival")
        _deadline(timeout)
        machine = Machine.from_wire(await self._t.unary(
            "Machine", "Create",
            create_machine_request(from_=from_, **options)))
        if arrival or wait:
            return await self._wait_arrival(
                machine, phase="running", asked="start", timeout=timeout,
                want_arrival=arrival)
        return machine

    async def get(self, machine):
        return Machine.from_wire(await self._t.unary(
            "Machine", "Get", {"machine": checked("machine", ref(machine))}))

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

    async def update(self, machine, *, name=None, labels=None, tags=None):
        return Machine.from_wire(await self._t.unary("Machine", "Update", {
            "machine": ref(machine), **describing(name, labels, tags)}))

    async def remove(self, machine, *, disks=None):
        """Async mirror: disks="boot" deletes only the block device
        named boot, identified before removal (see sync client)."""
        if disks not in (None, "boot", "all"):
            raise fail("invalid", "bad-disks",
                       'disks must be None, "boot" or "all"')
        boot_id = None
        if disks == "boot":
            try:
                boot_id = _boot_disk_id(await self.get(machine))
            except VirtaxError as exc:
                if exc.cls != "missing":
                    raise
        ans = await self._t.unary("Machine", "Remove",
                                  {"machine": ref(machine)})
        targets, left = _remove_targets(
            disks, ans.get("left") or [], boot_id)
        removed = []
        for d in targets:
            await self._t.unary("Disk", "Remove", {"disk": d})
            removed.append(d)
        left = [d for d in left if d not in removed]
        return {"removed": ans.get("removed", ref(machine)),
                "disks": removed, "left": left, "boot_disk": boot_id}

    async def _wanted(self, rpc, machine, extra=None, wait_phase=None,
                      asked=None, wait=False, arrival=False, timeout=None):
        _strict_bool(wait, "wait"); _strict_bool(arrival, "arrival")
        _deadline(timeout)
        ans = await self._t.unary(
            "Machine", rpc, {"machine": ref(machine), **(extra or {})})
        if arrival or wait:
            return await self._wait_arrival(
                machine, phase=wait_phase, asked=asked, timeout=timeout,
                want_arrival=arrival)
        return ans

    async def start(self, machine, *, wait=False, arrival=False,
                    timeout=None):
        return await self._wanted("Start", machine, wait_phase="running",
                                  asked="start", wait=wait,
                                  arrival=arrival, timeout=timeout)

    async def stop(self, machine, *, force=None, grace=None, wait=False,
                   arrival=False, timeout=None):
        extra = {}
        if force is not None:
            extra["force"] = _strict_bool(force, "force")
        if grace is not None:
            if isinstance(grace, bool) or not isinstance(grace, int) \
                    or not 0 <= grace <= 86400:
                raise ValueError("grace must be an int in 0..86400")
            extra["grace"] = grace
        return await self._wanted("Stop", machine, extra,
                                  wait_phase="stopped", wait=wait,
                                  arrival=arrival, timeout=timeout)

    async def restart(self, machine, *, force=None, grace=None,
                      arrival=False, timeout=None):
        stopped = await self.stop(machine, force=force, grace=grace,
                                  arrival=arrival, wait=not arrival,
                                  timeout=timeout)
        if arrival and not stopped.arrived:
            return stopped
        return await self.start(machine, arrival=arrival,
                                wait=not arrival, timeout=timeout)

    async def pause(self, machine, *, wait=False, arrival=False,
                    timeout=None):
        return await self._wanted("Pause", machine, wait_phase="paused",
                                  wait=wait, arrival=arrival,
                                  timeout=timeout)

    async def resume(self, machine, *, wait=False, arrival=False,
                     timeout=None):
        return await self._wanted("Resume", machine, wait_phase="running",
                                  wait=wait, arrival=arrival,
                                  timeout=timeout)

    async def hibernate(self, machine, *, wait=False, arrival=False,
                        timeout=None):
        return await self._wanted("Hibernate", machine,
                                  wait_phase="hibernated",
                                  asked="hibernation", wait=wait,
                                  arrival=arrival, timeout=timeout)

    async def wake(self, machine, *, wait=False, arrival=False,
                   timeout=None):
        return await self._wanted("Wake", machine, wait_phase="running",
                                  wait=wait, arrival=arrival,
                                  timeout=timeout)

    async def capture(self, machine, *, name=None, labels=None, tags=None,
                      wait=False):
        point = Point.from_wire(await self._t.unary("Machine", "Capture", {
            "machine": ref(machine), **describing(name, labels, tags)}))
        _strict_bool(wait, "wait")
        return await self._points.ready(point) if wait else point

    async def move(self, machine, *, to=None, held_still_at_most=None,
                   wait=False, arrival=False, timeout=None):
        _strict_bool(wait, "wait"); _strict_bool(arrival, "arrival")
        _deadline(timeout)
        before = await self.get(machine) if (wait or arrival) else None
        req = {"machine": ref(machine)}
        if to is not None:
            req["to"] = _bounded_str(to, "to (node name)")
        if held_still_at_most is not None:
            if isinstance(held_still_at_most, bool) \
                    or not isinstance(held_still_at_most, int) \
                    or held_still_at_most < 0:
                raise ValueError("held_still_at_most must be an int >= 0")
            req["held_still_at_most"] = held_still_at_most
        ans = await self._t.unary("Machine", "Move", req)
        if wait or arrival:
            return await self._wait_arrival(
                machine, moved_to=to,
                moved_from=before.on if before else None,
                move_known=True, asked="move", timeout=timeout,
                want_arrival=arrival)
        return Machine.from_wire(ans) if "shape" in ans \
            else await self.get(machine)

    async def back(self, machine, *, silent=None):
        req = {"machine": ref(machine)}
        if silent is not None:
            req["silent"] = _strict_bool(silent, "silent")
        return Machine.from_wire(await self._t.unary("Machine", "Back", req))

    async def resize(self, machine, *, cpus=None, memory=None):
        if cpus is None and memory is None:
            raise ValueError("resize needs cpus= and/or memory=")
        req = {"machine": ref(machine)}
        if cpus is not None:
            if isinstance(cpus, bool) or not isinstance(cpus, int) \
                    or not 1 <= cpus <= 1024:
                raise ValueError("cpus must be an int in 1..1024")
            req["cpus"] = cpus
        if memory is not None:
            if isinstance(memory, bool) or not isinstance(memory, int) \
                    or not 1 <= memory <= 16 * 1024 ** 4:
                raise ValueError("memory must be an int byte count in 1..16TiB")
            req["memory"] = memory
        return Machine.from_wire(await self._t.unary("Machine", "Resize", req))

    async def add_device(self, machine, device):
        return Machine.from_wire(await self._t.unary("Machine", "Plug", {
            "machine": ref(machine), "device": device_in(device)}))

    async def add_block(self, machine, *, disk, name="data", mount_at=None):
        return await self.add_device(
            machine, block_device(disk, name, mount_at))

    async def add_net(self, machine, *, network, name="main", ip=None,
                      egress=None, names=None):
        return await self.add_device(
            machine, net_device(network, name, ip, egress, names))

    async def remove_device(self, machine, name):
        return Machine.from_wire(await self._t.unary("Machine", "Unplug", {
            "machine": ref(machine),
            "name": _bounded_str(name, "device name", max_len=128)}))

    async def set_egress(self, machine, net, egress):
        return Machine.from_wire(await self._t.unary("Machine", "Egress", {
            "machine": ref(machine),
            "net": _bounded_str(net, "net name", max_len=128),
            "egress": egress_in(egress)}))

    async def set_names(self, machine, net, names):
        return Machine.from_wire(await self._t.unary("Machine", "Names", {
            "machine": ref(machine),
            "net": _bounded_str(net, "net name", max_len=128),
            "names": [_hostname(n, "net name") for n in
                      _str_list(names, "names", max_items=128,
                                max_len=253)]}))

    async def until(self, machine, phase, *, timeout=None,
                    poll_interval=0.25):
        if phase not in ("stopped", "running", "paused", "hibernated"):
            raise ValueError(f"bad phase: {phase!r}")
        deadline, poll_interval = _deadline(timeout, poll_interval)
        while True:
            current = await self.get(machine)
            if current.phase == phase:
                return current
            if deadline is not None and time.monotonic() >= deadline:
                raise fail("unavailable", "timed-out",
                           f"machine {ref(machine)} did not reach {phase}",
                           machine=ref(machine), phase=current.phase,
                           wanted=current.wanted, on=current.on,
                           ended=current.ended)
            await asyncio.sleep(poll_interval)

    async def _wait_arrival(self, machine, *, phase=None, moved_to=None,
                            moved_from=None, move_known=False, asked=None,
                            timeout=None, poll_interval=0.25,
                            want_arrival=False):
        deadline, poll_interval = _deadline(timeout, poll_interval)
        seen_switched = seen_current = False

        def judge(current):
            nonlocal seen_switched, seen_current
            if move_known and moved_to is not None:
                if current.on == moved_to or \
                        current.arriving_from == moved_to:
                    seen_switched = True
                if current.moving == moved_to or current.on == moved_to \
                        or current.arriving_from is not None:
                    seen_current = True
            return judged(current, phase=phase, moved_to=moved_to,
                          moved_from=moved_from, move_known=move_known,
                          asked=asked, seen_switched=seen_switched,
                          seen_current=seen_current)

        def finish(arrival):
            if want_arrival or arrival.arrived:
                return arrival if want_arrival else arrival.machine
            raise fail("conflict", arrival.state.replace("_", "-"),
                       arrival.why or
                       f"the wait ended {arrival.state.replace('_', ' ')}",
                       machine=arrival.machine.id, doing=arrival.doing)

        def timed_out(current):
            raise fail("unavailable", "timed-out",
                       f"machine {ref(machine)} did not arrive "
                       f"(phase={current.phase} wanted={current.wanted} "
                       f"on={current.on})",
                       machine=ref(machine), phase=current.phase,
                       wanted=current.wanted, on=current.on,
                       ended=current.ended,
                       called_off=current.called_off)

        try:
            async for current in self.watch(machine, refollow=False):
                arrival = judge(current)
                if arrival is not None:
                    return finish(arrival)
                if deadline is not None and time.monotonic() >= deadline:
                    timed_out(current)
        except VirtaxError as error:
            # Watch stream capped by per-RPC timeout during cold
            # boot is not machine failure: poll to own deadline.
            if error.code not in ("not-in-api", "unreachable",
                                  "deadline-exceeded", "timed-out"):
                raise
        while True:
            current = await self.get(machine)
            arrival = judge(current)
            if arrival is not None:
                return finish(arrival)
            if deadline is not None and time.monotonic() >= deadline:
                timed_out(current)
            await asyncio.sleep(poll_interval)

    async def watch(self, machine, *, refollow=True, after=None):
        _strict_bool(refollow, "refollow")
        if after is not None and (isinstance(after, bool)
                or not isinstance(after, int) or after < 0):
            raise ValueError("after must be an int >= 0")
        machine_id = ref(machine)
        current = await self.get(machine_id)
        import copy
        last = copy.deepcopy(current.raw)
        yield current
        cursor = after
        while True:
            req = {"follow": True, "machine": machine_id}
            if cursor is not None:
                req["after"] = cursor
            try:
                async for event in self._t.server_stream(
                        "Cluster", "Events", req):
                    if not isinstance(event, dict):
                        continue
                    if isinstance(event.get("at"), int) \
                            and not isinstance(event.get("at"), bool):
                        cursor = event["at"]
                    what = event.get("what")
                    body = event.get(what) if what else {}
                    if not isinstance(body, dict):
                        body = {}
                    if what == "machine_removed" and \
                            body.get("machine") == machine_id:
                        return
                    if body.get("machine") not in (None, machine_id):
                        continue
                    try:
                        current = await self.get(machine_id)
                    except VirtaxError as error:
                        if error.cls == "missing":
                            return
                        raise
                    if current.raw != last:
                        last = copy.deepcopy(current.raw)
                        yield current
            except VirtaxError as error:
                if error.code == "not-in-api":
                    return
                raise
            if not refollow:
                return
            await asyncio.sleep(0.25)

    async def moving(self, machine):
        async for item in self._t.server_stream(
                "Machine", "Moving", {"machine": ref(machine)}):
            yield MoveProgress.from_wire(item)

    async def console(self, machine) -> AsyncDuplex:
        return AsyncDuplex(self._t, "Machine", "Console",
                           [{"machine": ref(machine)}], field="typed")

    async def spawn(self, machine, command, *, cwd=None, env=None,
                    user=None, terminal=None, timeout=None, keep=None,
                    as_=None) -> AsyncProcess:
        spec = _exec_spec(command, cwd=cwd, env=env, user=user,
                          timeout=timeout, keep=keep, as_=as_,
                          terminal=terminal)
        return AsyncProcess(self._t, "Exec",
                            {"start": {"machine": ref(machine),
                                       "exec": spec}})

    async def join(self, machine, as_) -> AsyncProcess:
        as_ = _bounded_str(as_, "as (exec name)")
        return AsyncProcess(self._t, "Join",
                            {"start": {"machine": ref(machine),
                                       "exec": as_}})

    async def connect(self, machine, *, shell="/bin/sh", user=None,
                      terminal=(80, 24)) -> AsyncProcess:
        return await self.spawn(machine, [shell], user=user,
                                terminal=terminal)

    async def tunnel(self, machine, port=None, *, address=None,
                     socket=None) -> AsyncDuplex:
        if socket is not None and (port is not None or address is not None):
            raise ValueError("tunnel takes socket= or port=/address=, not both")
        start: dict = {"machine": ref(machine)}
        if socket is not None:
            start["socket"] = _bounded_str(socket, "socket path",
                                           max_len=4096)
        else:
            if isinstance(port, bool) or not isinstance(port, int) \
                    or not 1 <= port <= 65535:
                raise ValueError("tunnel port must be an int in 1..65535")
            target = {"port": port}
            if address is not None:
                target["address"] = _ip_str(address, "tunnel address")
            start["port"] = target
        return AsyncDuplex(self._t, "Inside", "Tunnel", [start],
                           field="chunk")

    async def service(self, machine, service) -> AsyncGuestChannel:
        return AsyncGuestChannel(self._t, machine,
                                 _bounded_str(service, "service name"))

    async def set_environment(self, machine, environment):
        return Machine.from_wire(await self._t.unary(
            "Inside", "Environment",
            {"machine": ref(machine),
             "environment": environment_in(environment)}))

    async def set_env(self, machine, name, value):
        name = _bounded_str(name, "env name", max_len=256)
        current = await self.get(machine)
        environment = environment_out(current.raw.get("inside"))
        if value is None:
            environment["env"].pop(name, None)
        else:
            environment["env"][name] = value
        return await self.set_environment(machine, environment)

    async def _set_services(self, machine, services):
        return Machine.from_wire(await self._t.unary(
            "Inside", "Services",
            {"machine": ref(machine), "services": services_in(services)}))

    async def add_service(self, machine, service, config=None):
        current = await self.get(machine)
        services = [s for s in services_out(
            (current.raw.get("inside") or {}).get("services"))
            if s["service"] != service]
        entry = {"service": service}
        if config is not None:
            entry["config"] = config
        services.append(entry)
        return await self._set_services(machine, services)

    async def configure_service(self, machine, service, config):
        current = await self.get(machine)
        services = services_out(
            (current.raw.get("inside") or {}).get("services"))
        found = False
        for entry in services:
            if entry["service"] == service:
                entry["config"] = config
                found = True
        if not found:
            raise fail("missing", "no-such-service",
                       f"machine has no service {service!r} to configure",
                       service=service if isinstance(service, str) else None)
        return await self._set_services(machine, services)

    async def remove_service(self, machine, service):
        current = await self.get(machine)
        services = [s for s in services_out(
            (current.raw.get("inside") or {}).get("services"))
            if s["service"] != service]
        return await self._set_services(machine, services)

    async def add_cpu(self, machine, count=1):
        current = await self.get(machine)
        return await self.resize(machine, cpus=current.cpus + _positive_int(count, 'count'))

    async def remove_cpu(self, machine, count=1):
        current = await self.get(machine)
        return await self.resize(machine, cpus=current.cpus - _positive_int(count, 'count'))

    async def add_memory(self, machine, amount):
        current = await self.get(machine)
        return await self.resize(machine, memory=current.memory + _positive_int(amount, 'amount'))

    async def remove_memory(self, machine, amount):
        current = await self.get(machine)
        return await self.resize(machine, memory=current.memory - _positive_int(amount, 'amount'))

    async def exec(self, machine, command, *, input=None, cwd=None,
                   env=None, user=None, timeout=None, keep=None, as_=None,
                   terminal=None, max_output_bytes=None) -> ExecResult:
        if max_output_bytes is not None and (
                isinstance(max_output_bytes, bool)
                or not isinstance(max_output_bytes, int)
                or max_output_bytes < 0):
            raise fail("invalid", "bad-max-output",
                       "max_output_bytes must be an int >= 0 or None")
        exec_req = _exec_spec(command, cwd=cwd, env=env, user=user,
                              timeout=timeout, keep=keep, as_=as_,
                              terminal=terminal)

        async def requests():
            yield {"start": {"machine": ref(machine), "exec": exec_req}}
            if input is not None:
                yield {"typed": {"bytes": bytes_in(input, "exec input")}}
            yield {"typed": {"end": True}}

        output, errors, code = [], [], None
        received = 0
        async for item in self._t.bidi("Inside", "Exec", requests()):
            if not isinstance(item, dict):
                raise fail("unavailable", "bad-response",
                           "exec stream item is not an object")
            for field_name, sink in (("output", output),
                                     ("errors", errors)):
                if field_name in item:
                    chunk = _as_bytes(item[field_name])
                    received += len(chunk)
                    if max_output_bytes is not None \
                            and received > max_output_bytes:
                        raise fail(
                            "unavailable", "output-too-large",
                            f"exec output exceeded {max_output_bytes} bytes",
                            received=received)
                    sink.append(chunk)
            if "exited" in item:
                if code is not None:
                    raise fail("unavailable", "bad-response",
                               "exec stream sent two exit statuses")
                exited = item["exited"] if isinstance(
                    item["exited"], dict) else {}
                raw_code = exited.get("code", 128)
                if isinstance(raw_code, bool) \
                        or not isinstance(raw_code, int) \
                        or not 0 <= raw_code <= 255:
                    raise fail("unavailable", "bad-response",
                               f"exec exit code is not an int in 0..255: {raw_code!r}")
                code = raw_code
        if code is None:
            raise fail("unavailable", "cut-short",
                       "exec stream ended without an exit status",
                       received=received)
        return ExecResult(code=code, output=b"".join(output),
                          errors=b"".join(errors))

    async def logs(self, machine, *, follow=None, tail=None):
        req = {"machine": ref(machine)}
        if follow is not None:
            req["follow"] = _strict_bool(follow, "follow")
        if tail is not None:
            if isinstance(tail, bool) or not isinstance(tail, int) \
                    or tail < 0:
                raise ValueError("tail must be an int >= 0")
            req["tail"] = tail
        async for item in self._t.server_stream("Inside", "Logs", req):
            yield item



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
        self.license = AsyncLicenses(transport)

    async def wait_for_ready(self, thing, *, timeout=None):
        if isinstance(thing, Disk) or str(ref(thing)).startswith("dsk_"):
            return await self.disk.ready(thing, timeout=timeout)
        return await self.point.ready(thing, timeout=timeout)

    async def close(self):
        await self.transport.close()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.close()


def aconnect(endpoint=None, *, api_key=None, session=None,
             transport: AsyncTransport | None = None,
             descriptor_path=None, timeout=None) -> AsyncClient:
    if transport is not None:
        if endpoint is not None or api_key is not None \
                or session is not None or descriptor_path is not None \
                or timeout is not None:
            raise ValueError(
                "aconnect(transport=...) takes no endpoint/api_key/"
                "session/descriptor_path/timeout")
        return AsyncClient(transport)
    endpoint, proof = resolve_options(endpoint, api_key, session)
    return AsyncClient(AsyncGrpcTransport(endpoint, proof, descriptor_path,
                                          timeout=timeout))


@dataclass(frozen=True)
class AsyncSignIn:
    """TS signIn() result, async: show code/at, await .session()."""
    code: str
    at: str
    _client: "AsyncClient"
    _pairing: str

    async def session(self):
        try:
            return await self._client.access.paired(self._pairing)
        finally:
            await self._client.close()


async def asign_in(endpoint=None, *, descriptor_path=None,
                   transport=None, timeout=None) -> AsyncSignIn:
    """Async sign_in(): pairing with no proof, TS signIn parity."""
    if transport is not None:
        if endpoint is not None or descriptor_path is not None \
                or timeout is not None:
            raise ValueError(
                "asign_in(transport=...) takes no endpoint/"
                "descriptor_path/timeout")
        client = AsyncClient(transport)
    else:
        if endpoint is None:
            endpoint = os.environ.get("VIRTAX_API")
        if not endpoint:
            raise fail("invalid", "no-endpoint",
                       "asign_in needs an endpoint or VIRTAX_API")
        client = AsyncClient(AsyncGrpcTransport(endpoint, None,
                                                descriptor_path,
                                                timeout=timeout))
    try:
        pairing = await client.access.pair()
        if not all(isinstance(pairing.get(k), str) and pairing[k]
                   for k in ("code", "at", "pairing")):
            raise fail("unavailable", "bad-response",
                       "pairing answer is missing code/at/pairing")
    except BaseException:
        await client.close()
        raise
    return AsyncSignIn(code=pairing["code"], at=pairing["at"],
                       _client=client, _pairing=pairing["pairing"])
