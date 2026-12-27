"""Sync client. Namespace/method names mirror the TypeScript SDK
(snake_case): client.network / disk / point / image / machine (+ machine.fs).
One SDK call is one control-API call, except documented conveniences
(image.oci waits for ready, machine.until polls, exec collects a stream).
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Iterable

from .convert import (block_device, bytes_in, create_machine_request,
                      describing, device_in, egress_in, enum_value, environment_in,
                      environment_out, matching, net_device, services_in,
                      services_out)
from .errors import VirtaxError, fail
from .ids import checked, ref
from .models import (Arrival, Disk, ExecResult, FsEntry, Image, Machine,
                     MoveProgress, Network, Point, judged)
from .streams import Duplex, GuestChannel, Process
from .namespaces import (Access, Certificates, Cluster, Events, Gateways,
                         GuestServices, Hosts, HostServices, Issuers, Nodes,
                         Licenses, Ports, Ranges, RegistryCredentials,
                         Secrets,
                         UsageReports, Zones)
from .transport import GrpcTransport, Transport, resolve_options


def _path_bytes(path) -> bytes:
    import os
    if isinstance(path, (bytes, bytearray)):
        return bytes(path)
    if isinstance(path, (str, os.PathLike)):
        return os.fsencode(path)
    raise fail("invalid", "bad-path",
               f"path must be str or bytes, not {type(path).__name__}")


MAX_DISK_BYTES = 16 * 1024 ** 4  # 16 TiB sanity ceiling


def _check_disk_size(size):
    if isinstance(size, bool) or not isinstance(size, int) \
            or not 1 <= size <= MAX_DISK_BYTES:
        raise fail("invalid", "bad-disk-size",
                   "disk size must be an int byte count in "
                   "1..16TiB")
    return size


def _boot_disk_id(machine):
    """The machine's boot block disk id, by device name. The old
    remove(disks="boot") deleted left[0] -- whichever disk the
    server listed first -- which is a data disk whenever device
    order differs. Unknown boot disk means delete nothing."""
    for device in getattr(machine, "devices", None) or []:
        if isinstance(device, dict):
            block = device.get("block") or {}
            if isinstance(block, dict) and block.get("name") == "boot" \
                    and isinstance(block.get("disk"), str) \
                    and block["disk"]:
                return block["disk"]
    return None


def _remove_targets(disks, left, boot_id):
    if disks not in (None, "boot", "all"):
        raise fail("invalid", "bad-disks",
                   'disks must be None, "boot" or "all"')
    if not isinstance(left, list) or not all(
            isinstance(d, str) and d for d in left):
        raise fail("unavailable", "bad-response",
                   "machine remove returned a malformed disk list; "
                   "no disks deleted")
    unique = list(dict.fromkeys(left))
    if disks == "all":
        return unique, unique
    if disks == "boot" and boot_id in unique:
        return [boot_id], unique
    return [], unique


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

    def ready(self, disk, *, timeout=None, poll_interval=2.0):
        """Wait until the disk is ready (image pull / copy finished).

        Polls Disk.Get instead of one Disk.Ready unary: Ready is a
        server-side wait with no upstream deadline, so a per-RPC
        transport timeout capped it and a cold image pull died as
        deadline-exceeded at sandbox-create (boxd, 26 Dec) while the
        disk kept making server-side. Each poll is a short RPC the
        transport timeout may bound; timeout=None waits until ready
        or failed, like TS waitForReady."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            current = self.get(disk)
            if current.raw.get("failed"):
                raise fail("unavailable", "not-made",
                           current.raw["failed"])
            if current.ready:
                return current
            if deadline is not None and time.monotonic() >= deadline:
                raise fail("unavailable", "timed-out",
                           f"disk {ref(disk)} not ready "
                           f"(waiting={current.waiting})")
            time.sleep(poll_interval)

    def create(self, *, size, name=None, labels=None, tags=None, wait=False):
        return self._waited(self._t.unary("Disk", "Create", {
            "size": _check_disk_size(size),
            **describing(name, labels, tags)}), wait)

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
            "Disk", "Grow",
            {"disk": ref(disk), "size": _check_disk_size(size)}))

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

    def ready(self, point, *, timeout=None, poll_interval=2.0):
        """Poll Point.Get until ready/failed (see Disks.ready: one
        Point.Ready unary is a server-side wait a per-RPC timeout
        must not cap)."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            current = self.get(point)
            if current.failed:
                raise fail("conflict", "point-failed", current.failed,
                           point=current.id)
            if current.ready:
                return current
            if deadline is not None and time.monotonic() >= deadline:
                raise fail("unavailable", "timed-out",
                           f"point {ref(point)} not ready")
            time.sleep(poll_interval)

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

    def oci(self, from_, *, timeout=None, **options) -> Image:
        """OCI reference -> ready disk image; or a disk -> its image.
        timeout bounds the pull wait (polling), not one RPC."""
        if isinstance(from_, str) and not from_.startswith("dsk_"):
            made = self._disks.from_image(from_, **options)
            ready = self._disks.ready(made, timeout=timeout)
        else:
            ready = self._disks.ready(from_, timeout=timeout)
        says = ready.raw.get("says") or {}
        return Image(kind="oci", disk=ready.id, reference=says.get("image"),
                     digest=says.get("digest"),
                     defaults={"command": says.get("command") or [],
                               "args": says.get("args") or [],
                               "env": says.get("env") or {}})

    def efi(self, from_, *, timeout=None, **options) -> Image:
        if isinstance(from_, dict) and "url" in from_:
            made = self._disks.from_url(from_["url"], **options)
            return Image(kind="efi",
                         disk=self._disks.ready(made, timeout=timeout).id)
        return Image(kind="efi", disk=ref(from_))

    def point(self, point, *, disk=None, timeout=None) -> Image:
        """Wait for the point, copy its boot disk (unless given), and answer
        what machine.create(from_=...) takes to carry on from the point."""
        ready = self._points.ready(point, timeout=timeout)
        if disk is None and not (ready.disks or {}).get("boot"):
            raise fail("invalid", "no-boot-disk",
                       f"point {ready.id} has no boot disk to copy")
        boot = ref(disk) if disk is not None else self._disks.ready(
            self._disks.copy(ready.disks["boot"]), timeout=timeout).id
        return Image(kind=ready.kind, disk=boot, point=ready.id)


class MachineFs:
    def __init__(self, t: Transport):
        self._t = t

    def read_stream(self, machine, path, *, offset=None, length=None,
                    user=None):
        """TS readStream: byte chunks as they come; the end marker's sent
        count is checked, a short stream fails unavailable/cut-short."""
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if offset is not None:
            req["offset"] = offset
        if length is not None:
            req["length"] = length
        if user is not None:
            req["user"] = user
        received = 0
        for item in self._t.server_stream("Fs", "Read", req):
            if "bytes" in item:
                chunk = _as_bytes(item["bytes"])
                received += len(chunk)
                yield chunk
            elif "end" in item:
                sent = int((item["end"] or {}).get("sent", received))
                if sent != received:
                    raise fail("unavailable", "cut-short",
                               "the file stream ended early",
                               sent=sent, received=received)

    def read(self, machine, path, *, offset=None, length=None, user=None) -> bytes:
        return b"".join(self.read_stream(machine, path, offset=offset,
                                         length=length, user=user))

    def read_text(self, machine, path, **kw) -> str:
        return self.read(machine, path, **kw).decode()

    def write(self, machine, path, data, *, mode=None, user=None) -> FsEntry:
        raw = bytes_in(data, "file data")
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
    # block/net double as device constructors (existing Python surface)
    # and TS state lookups block(machine, name)/net(machine, name):
    # a machine id (mch_...) plus a plain name reads state, anything
    # else builds a device dict for create/add_device.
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

    def _device_state(self, machine, kind, name):
        current = self.get(machine)
        for device in current.devices:
            body = device.get(kind)
            if body and body.get("name") == name:
                state = {"kind": kind, **body}
                if kind == "net" and body.get("address"):
                    octets = body["address"].split(".")
                    if len(octets) == 4:
                        state["mac"] = "02:00:" + ":".join(
                            f"{int(o):02x}" for o in octets)
                return state
        raise fail("missing", "no-such-device",
                   f"the machine has no {kind} device named {name}",
                   name=name)

    def __init__(self, t: Transport, points: Points):
        self._t, self._points = t, points
        self.fs = MachineFs(t)

    def create(self, *, from_, wait=False, arrival=False, timeout=None,
               **options):
        """wait=True returns the running Machine (legacy); arrival=True
        returns an Arrival (TS wait semantics). See _wait_arrival."""
        req = create_machine_request(from_=from_, **options)
        machine = Machine.from_wire(self._t.unary("Machine", "Create", req))
        if arrival or wait:
            return self._wait_arrival(machine, phase="running",
                                      asked="start", timeout=timeout,
                                      want_arrival=arrival)
        return machine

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
        """Remove the machine; optionally its boot/all block disks
        after. disks="boot" deletes the disk of the block device
        NAMED boot (identified before removal), never merely the
        first disk the server lists; if the boot disk cannot be
        identified, no disk is deleted."""
        if disks not in (None, "boot", "all"):
            raise fail("invalid", "bad-disks",
                       'disks must be None, "boot" or "all"')
        boot_id = None
        if disks == "boot":
            try:
                boot_id = _boot_disk_id(self.get(machine))
            except VirtaxError as exc:
                if exc.cls != "missing":
                    raise
        ans = self._t.unary("Machine", "Remove", {"machine": ref(machine)})
        targets, left = _remove_targets(
            disks, ans.get("left") or [], boot_id)
        removed_disks = []
        for d in targets:
            self._t.unary("Disk", "Remove", {"disk": d})
            removed_disks.append(d)
        left = [d for d in left if d not in removed_disks]
        return {"removed": ans.get("removed", ref(machine)),
                "disks": removed_disks, "left": left,
                "boot_disk": boot_id}

    def _wanted(self, rpc, machine, extra=None, wait_phase=None,
                asked=None, wait=False, arrival=False, timeout=None):
        req = {"machine": ref(machine), **(extra or {})}
        ans = self._t.unary("Machine", rpc, req)
        if arrival or wait:
            return self._wait_arrival(machine, phase=wait_phase, asked=asked,
                                      timeout=timeout,
                                      want_arrival=arrival)
        return ans

    def start(self, machine, *, wait=False, arrival=False, timeout=None):
        return self._wanted("Start", machine, wait_phase="running",
                            asked="start", wait=wait, arrival=arrival,
                            timeout=timeout)

    def stop(self, machine, *, force=None, grace=None, wait=False,
             arrival=False, timeout=None):
        extra = {}
        if force is not None:
            extra["force"] = force
        if grace is not None:
            extra["grace"] = grace
        return self._wanted("Stop", machine, extra, wait_phase="stopped",
                            wait=wait, arrival=arrival, timeout=timeout)

    def restart(self, machine, *, force=None, grace=None, arrival=False,
                timeout=None):
        stopped = self.stop(machine, force=force, grace=grace,
                            arrival=arrival, wait=not arrival,
                            timeout=timeout)
        if arrival and not stopped.arrived:
            return stopped
        return self.start(machine, arrival=arrival, wait=not arrival,
                          timeout=timeout)

    def pause(self, machine, *, wait=False, arrival=False, timeout=None):
        return self._wanted("Pause", machine, wait_phase="paused",
                            wait=wait, arrival=arrival, timeout=timeout)

    def resume(self, machine, *, wait=False, arrival=False, timeout=None):
        return self._wanted("Resume", machine, wait_phase="running",
                            wait=wait, arrival=arrival, timeout=timeout)

    def hibernate(self, machine, *, wait=False, arrival=False, timeout=None):
        return self._wanted("Hibernate", machine, wait_phase="hibernated",
                            asked="hibernation", wait=wait, arrival=arrival,
                            timeout=timeout)

    def wake(self, machine, *, wait=False, arrival=False, timeout=None):
        return self._wanted("Wake", machine, wait_phase="running",
                            wait=wait, arrival=arrival, timeout=timeout)

    def capture(self, machine, *, name=None, labels=None, tags=None, wait=False):
        point = Point.from_wire(self._t.unary("Machine", "Capture", {
            "machine": ref(machine), **describing(name, labels, tags)}))
        return self._points.ready(point) if wait else point

    def move(self, machine, *, to=None, held_still_at_most=None,
             wait=False, arrival=False, timeout=None):
        before = self.get(machine) if (wait or arrival) else None
        req = {"machine": ref(machine)}
        if to is not None:
            req["to"] = to
        if held_still_at_most is not None:
            req["held_still_at_most"] = held_still_at_most
        ans = self._t.unary("Machine", "Move", req)
        if wait or arrival:
            return self._wait_arrival(
                machine, moved_to=to, moved_from=before.on if before else None,
                move_known=True, asked="move", timeout=timeout,
                want_arrival=arrival)
        return Machine.from_wire(ans) if "shape" in ans else self.get(machine)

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
        """Wait until the machine is in phase; returns it, or timed-out.
        (Arrival-judged waits live on the lifecycle calls: arrival=True.)"""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            current = self.get(machine)
            if current.phase == phase:
                return current
            if deadline is not None and time.monotonic() >= deadline:
                raise fail("unavailable", "timed-out",
                           f"machine {ref(machine)} did not reach {phase} "
                           f"(phase={current.phase} wanted={current.wanted})",
                           machine=ref(machine), phase=current.phase,
                           wanted=current.wanted, on=current.on,
                           ended=current.ended)
            time.sleep(poll_interval)

    def _wait_arrival(self, machine, *, phase=None, moved_to=None,
                      moved_from=None, move_known=False, asked=None,
                      timeout=None, poll_interval=0.25, want_arrival=False):
        """TS Arrival wait, judged by models.judged() over watch() states
        (events when the stream lives, polling when it ends early).
        timeout is a Python-side bound TS does not impose; None waits
        until judged. Legacy wait=True unwraps arrived to the Machine
        and raises on called-off/overtaken."""
        deadline = None if timeout is None else time.monotonic() + timeout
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

        # events first: watch yields current state, then each change
        try:
            for current in self.watch(machine, refollow=False):
                arrival = judge(current)
                if arrival is not None:
                    return finish(arrival)
                if deadline is not None and time.monotonic() >= deadline:
                    timed_out(current)
        except VirtaxError as error:
            # deadline-exceeded: the transport per-RPC timeout capped
            # the watch stream before the machine arrived (cold boot
            # outlived it) -- that is not the machine failing, so fall
            # through to polling until this wait's own deadline.
            if error.code not in ("not-in-api", "unreachable",
                                  "deadline-exceeded", "timed-out"):
                raise
        # stream ended (or no events surface): poll to the deadline
        while True:
            current = self.get(machine)
            arrival = judge(current)
            if arrival is not None:
                return finish(arrival)
            if deadline is not None and time.monotonic() >= deadline:
                timed_out(current)
            time.sleep(poll_interval)

    def watch(self, machine, *, refollow=True, after=None):
        """TS watch: the machine now, then each change, until removed.
        Follows Cluster.Events; a stream that ends is refollowed after
        250ms unless refollow=False (finite fakes/tests)."""
        machine_id = ref(machine)
        current = self.get(machine_id)
        import copy
        last = copy.deepcopy(current.raw)
        yield current
        cursor = after
        while True:
            req = {"follow": True, "machine": machine_id}
            if cursor is not None:
                req["after"] = cursor
            try:
                for event in self._t.server_stream("Cluster", "Events", req):
                    if isinstance(event.get("at"), int):
                        cursor = event["at"]
                    what = event.get("what")
                    body = event.get(what) or {} if what else {}
                    if what == "machine_removed" and \
                            body.get("machine") == machine_id:
                        return
                    if body.get("machine") not in (None, machine_id):
                        continue
                    try:
                        current = self.get(machine_id)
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
            time.sleep(0.25)

    def moving(self, machine):
        """MoveProgress stream for a move in flight; not-moving otherwise."""
        for item in self._t.server_stream(
                "Machine", "Moving", {"machine": ref(machine)}):
            yield MoveProgress.from_wire(item)

    def console(self, machine) -> Duplex:
        """Serial console duplex: write typed bytes, read output bytes."""
        return Duplex(self._t, "Machine", "Console",
                      [{"machine": ref(machine)}], field="typed")

    def spawn(self, machine, command, *, cwd=None, env=None, user=None,
              terminal=None, timeout=None, keep=None, as_=None) -> Process:
        """TS spawn: a running command you can write to and watch end."""
        spec: dict = {"command": list(command)}
        if cwd is not None:
            spec["cwd"] = cwd
        if env is not None:
            spec["env"] = dict(env)
        if user is not None:
            spec["user"] = user
        if terminal is not None:
            spec["terminal"] = {"columns": terminal[0], "rows": terminal[1]}
        if timeout is not None:
            spec["timeout"] = timeout
        if keep is not None:
            spec["keep"] = keep
        if as_ is not None:
            spec["as"] = as_
        return Process(self._t, "Exec",
                       {"start": {"machine": ref(machine), "exec": spec}})

    def join(self, machine, as_) -> Process:
        """Attach to a kept command by name (TS join)."""
        return Process(self._t, "Join",
                       {"start": {"machine": ref(machine), "exec": as_}})

    def connect(self, machine, *, shell="/bin/sh", user=None,
                terminal=(80, 24)) -> Process:
        """TS connect: spawn a shell on a terminal."""
        return self.spawn(machine, [shell], user=user, terminal=terminal)

    def tunnel(self, machine, port=None, *, address=None,
               socket=None) -> Duplex:
        """TS tunnel(port); address/socket are proto-allowed extensions."""
        start: dict = {"machine": ref(machine)}
        if socket is not None:
            start["socket"] = socket
        else:
            target = {"port": port}
            if address is not None:
                target["address"] = address
            start["port"] = target
        return Duplex(self._t, "Inside", "Tunnel", [start], field="chunk")

    def service(self, machine, service) -> GuestChannel:
        """Channel to a guest service running in the machine (TS service)."""
        return GuestChannel(self._t, machine, service)

    def set_environment(self, machine, environment):
        return Machine.from_wire(self._t.unary("Inside", "Environment", {
            "machine": ref(machine),
            "environment": environment_in(environment)}))

    def set_env(self, machine, name, value):
        """Set/delete one env entry, preserving env_from/files (TS setEnv).
        value: str | SecretRef dict/(store,name) | None to delete."""
        current = self.get(machine)
        environment = environment_out(current.raw.get("inside"))
        if value is None:
            environment["env"].pop(name, None)
        else:
            environment["env"][name] = value
        return self.set_environment(machine, environment)

    def _set_services(self, machine, services):
        return Machine.from_wire(self._t.unary("Inside", "Services", {
            "machine": ref(machine), "services": services_in(services)}))

    def add_service(self, machine, service, config=None):
        current = self.get(machine)
        services = [s for s in services_out(
            (current.raw.get("inside") or {}).get("services"))
            if s["service"] != service]
        entry = {"service": service}
        if config is not None:
            entry["config"] = config
        services.append(entry)
        return self._set_services(machine, services)

    def configure_service(self, machine, service, config):
        current = self.get(machine)
        services = services_out(
            (current.raw.get("inside") or {}).get("services"))
        for entry in services:
            if entry["service"] == service:
                entry["config"] = config
        return self._set_services(machine, services)

    def remove_service(self, machine, service):
        current = self.get(machine)
        services = [s for s in services_out(
            (current.raw.get("inside") or {}).get("services"))
            if s["service"] != service]
        return self._set_services(machine, services)

    def add_cpu(self, machine, count=1):
        current = self.get(machine)
        return self.resize(machine, cpus=current.cpus + count)

    def remove_cpu(self, machine, count=1):
        current = self.get(machine)
        return self.resize(machine, cpus=current.cpus - count)

    def add_memory(self, machine, amount):
        current = self.get(machine)
        return self.resize(machine, memory=current.memory + amount)

    def remove_memory(self, machine, amount):
        current = self.get(machine)
        return self.resize(machine, memory=current.memory - amount)

    def exec(self, machine, command: Iterable[str], *, input=None, cwd=None,
             env=None, user=None, timeout=None, keep=None, as_=None,
             terminal=None, max_output_bytes=None) -> ExecResult:
        if not isinstance(command, (str, bytes)):
            try:
                command = list(command)
            except TypeError:
                command = []
        if isinstance(command, (str, bytes)) or not command \
                or not all(isinstance(c, str) and c for c in command):
            raise fail("invalid", "bad-command",
                       "command must be a non-empty list of strings")
        if max_output_bytes is not None and (
                isinstance(max_output_bytes, bool)
                or not isinstance(max_output_bytes, int)
                or max_output_bytes < 0):
            raise fail("invalid", "bad-max-output",
                       "max_output_bytes must be an int >= 0 or None")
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
        if terminal is not None:
            exec_req["terminal"] = {"columns": terminal[0],
                                    "rows": terminal[1]}
        requests = [{"start": {"machine": ref(machine), "exec": exec_req}}]
        if input is not None:
            data = bytes_in(input, "exec input")
            requests.append({"typed": {"bytes": data}})
        requests.append({"typed": {"end": True}})
        output, errors, code = [], [], 128
        received = 0
        for item in self._t.bidi("Inside", "Exec", requests):
            if "output" in item or "errors" in item:
                chunk = _as_bytes(item["output"] if "output" in item
                                  else item["errors"])
                received += len(chunk)
                if max_output_bytes is not None and received > max_output_bytes:
                    raise fail("unavailable", "output-too-large",
                               f"exec output exceeded {max_output_bytes} bytes",
                               received=received)
                (output if "output" in item else errors).append(chunk)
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
        self.license = Licenses(transport)

    def wait_for_ready(self, thing, *, timeout=None):
        if isinstance(thing, Disk) or str(ref(thing)).startswith("dsk_"):
            return self.disk.ready(thing, timeout=timeout)
        return self.point.ready(thing, timeout=timeout)

    def close(self):
        self.transport.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def connect(endpoint=None, *, api_key=None, session=None,
            transport: Transport | None = None, descriptor_path=None,
            timeout=None) -> Client:
    if transport is not None:
        return Client(transport)
    endpoint, proof = resolve_options(endpoint, api_key, session)
    return Client(GrpcTransport(endpoint, proof, descriptor_path,
                                timeout=timeout))


@dataclass(frozen=True)
class SignIn:
    """TS signIn() result: show ``code``/``at`` to the person, then
    ``session()`` waits server-side for their approval (Access.Paired)
    and answers the Session. The unauthenticated pairing client is
    closed once the wait finishes, exactly like TS."""
    code: str
    at: str
    _client: "Client"
    _pairing: str

    def session(self):
        try:
            return self._client.access.paired(self._pairing)
        finally:
            self._client.close()


def sign_in(endpoint=None, *, descriptor_path=None,
            transport=None, timeout=None) -> SignIn:
    """TS signIn({endpoint}): start a pairing sign-in with no proof.
    Returns the code/address to show the person; call .session() to
    wait for approval. Endpoint rules/env fallbacks match connect(),
    minus the api key (pairing is how you get a session)."""
    if transport is not None:
        client = Client(transport)
    else:
        if endpoint is None:
            endpoint = os.environ.get("VIRTAX_API")
        if not endpoint:
            raise fail("invalid", "no-endpoint",
                       "sign_in needs an endpoint or VIRTAX_API")
        client = Client(GrpcTransport(endpoint, None, descriptor_path,
                                      timeout=timeout))
    try:
        pairing = client.access.pair()
    except BaseException:
        client.close()
        raise
    return SignIn(code=pairing["code"], at=pairing["at"],
                  _client=client, _pairing=pairing["pairing"])
