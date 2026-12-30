"""Sync client. Namespace/method names mirror the TypeScript SDK
(snake_case): client.network / disk / point / image / machine (+ machine.fs).
One SDK call is one control-API call, except documented conveniences
(image.oci waits for ready, machine.until polls, exec collects a stream).
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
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



# -- shared argument validation (sync + async) -------------------------------
from .convert import (bounded_str as _bounded_str, hostname as _hostname,
                      ip_address_str as _ip_str, opt_bool as _opt_bool,
                      str_list as _str_list, strict_bool as _strict_bool,
                      wait_params as _wait_params)


def _positive_int(value, what):
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{what} must be a positive int")
    return value


def _deadline(timeout, poll_interval=0.25):
    timeout, poll = _wait_params(timeout, poll_interval)
    return (None if timeout is None else time.monotonic() + timeout), poll


def _exec_spec(command, cwd=None, env=None, user=None, timeout=None,
               keep=None, as_=None, terminal=None):
    """One exec/spawn spec, validated identically for exec() and
    spawn() (spawn used to shred a string command into characters
    and pass every other field to the wire unchecked)."""
    spec: dict = {"command": _str_list(
        command, "command", max_items=1024, max_len=131072,
        allow_empty=False, allow_newlines=True)}
    if cwd is not None:
        spec["cwd"] = _bounded_str(cwd, "cwd", max_len=4096)
    if env is not None:
        if not isinstance(env, dict) or len(env) > 1024:
            raise ValueError("env must be a dict of at most 1024 entries")
        spec["env"] = {
            _bounded_str(k, "env name", max_len=256):
            _bounded_str(v, "env value", max_len=131072, allow_empty=True)
            for k, v in env.items()}
    if user is not None:
        spec["user"] = _bounded_str(user, "user", max_len=128)
    if timeout is not None:
        # Wire timeout is a duration dict or seconds; validate the
        # shape here so a typo fails before the command starts.
        if isinstance(timeout, dict):
            if set(timeout) - {"seconds", "nanos"} \
                    or "seconds" not in timeout or any(
                        isinstance(timeout[k], bool)
                        or not isinstance(timeout[k], int)
                        or timeout[k] < 0 for k in timeout) \
                    or timeout["seconds"] > 7 * 86400 \
                    or timeout.get("nanos", 0) > 999_999_999:
                raise ValueError(f"bad exec timeout: {timeout!r}")
            spec["timeout"] = dict(timeout)
        elif isinstance(timeout, bool) \
                or not isinstance(timeout, (int, float)) \
                or timeout != timeout or timeout in (float("inf"),) \
                or timeout <= 0 or timeout > 7 * 86400:
            raise ValueError(f"bad exec timeout: {timeout!r}")
        else:
            spec["timeout"] = timeout
    if keep is not None:
        spec["keep"] = _strict_bool(keep, "keep")
    if as_ is not None:
        spec["as"] = _bounded_str(as_, "as (exec name)")
    if terminal is not None:
        if not isinstance(terminal, (tuple, list)) or len(terminal) != 2 \
                or any(isinstance(v, bool) or not isinstance(v, int)
                       or not 1 <= v <= 10000 for v in terminal):
            raise ValueError(
                f"terminal must be (columns, rows) ints in 1..10000: {terminal!r}")
        spec["terminal"] = {"columns": terminal[0], "rows": terminal[1]}
    return spec


def _url_in(url):
    """Image/disk source URL: http(s) only, no embedded credentials
    (they would ride logs), no fragment, bounded."""
    from urllib.parse import urlsplit
    if not isinstance(url, str) or not url or len(url) > 4096 \
            or any(c.isspace() or ord(c) < 32 for c in url):
        raise ValueError(f"bad url: {url!r}")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname \
            or parts.username or parts.password or parts.fragment:
        raise ValueError(
            "url must be http(s)://host/path without credentials/fragment")
    return url


def _image_ref_in(image):
    if not isinstance(image, str) or not image or len(image) > 1024 \
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127
                   for c in image):
        raise ValueError(f"bad image reference: {image!r}")
    return image


def _path_bytes(path) -> bytes:
    import os
    if isinstance(path, (bytes, bytearray)):
        raw = bytes(path)
    elif isinstance(path, (str, os.PathLike)):
        raw = os.fsencode(path)
    else:
        raw = None
    if raw is not None:
        if not raw or len(raw) > 4096 or b"\x00" in raw:
            raise fail("invalid", "bad-path",
                       "path must be 1..4096 bytes without NUL")
        return raw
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
            from .convert import _cidr
            req["range"] = str(_cidr(range, "network range"))
        if extern is not None:
            if not isinstance(extern, dict) or len(extern) > 32:
                raise ValueError("extern must be a dict of at most 32 entries")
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
            if not isinstance(extern, dict) or len(extern) > 32:
                raise ValueError("extern must be a dict of at most 32 entries")
            req["extern"] = extern
        return Network.from_wire(self._t.unary("Network", "Update", req))

    def members(self, network, machines: "Machines"):
        nid = ref(network)
        out = []
        for m in machines.list(network=nid):
            for d in m.devices:
                net = d.get("net") if isinstance(d, dict) else None
                if isinstance(net, dict) \
                        and net.get("network") == nid and net.get("address"):
                    import ipaddress as _ipa
                    try:
                        addr = _ipa.ip_address(net["address"])
                    except (ValueError, TypeError):
                        continue  # malformed wire address: skip, never crash
                    if addr.version != 4:
                        continue
                    ip = str(addr)
                    mac = ":".join(["02", "00"] + [
                        f"{p:02x}" for p in addr.packed])
                    out.append({"machine": m.id, "net": net.get("name", ""),
                                "ip": ip, "mac": mac})
        return out

    def remove(self, network):
        self._t.unary("Network", "Remove", {"network": ref(network)})


class Disks:
    def __init__(self, t: Transport):
        self._t = t

    def _waited(self, wire, wait):
        _strict_bool(wait, "wait")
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
        deadline, poll_interval = _deadline(timeout, poll_interval)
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
        return self._waited(self._t.unary("Disk", "FromImage", req), wait)

    def from_url(self, url, *, name=None, labels=None, tags=None, wait=False):
        return self._waited(self._t.unary("Disk", "FromUrl", {
            "url": _url_in(url), **describing(name, labels, tags)}), wait)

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
            req["frozen"] = _strict_bool(frozen, "frozen")
        if unused is not None:
            req["unused"] = _strict_bool(unused, "unused")
        ans = self._t.unary("Disk", "List", req)
        return [Disk.from_wire(w) for w in ans.get("disks") or []]

    def update(self, disk, *, name=None, labels=None, tags=None):
        return Disk.from_wire(self._t.unary("Disk", "Update", {
            "disk": ref(disk), **describing(name, labels, tags)}))

    def pin(self, disk, *, on=None):
        return Disk.from_wire(self._t.unary(
            "Disk", "Pin", {"disk": ref(disk),
                            "on": _str_list([] if on is None else on, "on (node names)",
                                            max_items=256)}))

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
        deadline, poll_interval = _deadline(timeout, poll_interval)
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
            "Point", "Pin", {"point": ref(point),
                             "on": _str_list([] if on is None else on, "on (node names)",
                                             max_items=256)}))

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
        _deadline(timeout)
        if isinstance(from_, str) and not from_.startswith("dsk_"):
            made = self._disks.from_image(from_, **options)
            ready = self._disks.ready(made, timeout=timeout)
        else:
            ready = self._disks.ready(from_, timeout=timeout)
        says = ready.raw.get("says")
        if not isinstance(says, dict):
            says = {}
        return Image(kind="oci", disk=ready.id, reference=says.get("image"),
                     digest=says.get("digest"),
                     defaults={"command": says.get("command") or [],
                               "args": says.get("args") or [],
                               "env": says.get("env") or {}})

    def efi(self, from_, *, timeout=None, **options) -> Image:
        _deadline(timeout)
        if isinstance(from_, dict):
            if set(from_) != {"url"}:
                raise ValueError("efi dict source must be exactly {'url': ...}")
            made = self._disks.from_url(from_["url"], **options)
            return Image(kind="efi",
                         disk=self._disks.ready(made, timeout=timeout).id)
        return Image(kind="efi", disk=ref(from_))

    def point(self, point, *, disk=None, timeout=None) -> Image:
        """Wait for the point, copy its boot disk (unless given), and answer
        what machine.create(from_=...) takes to carry on from the point."""
        _deadline(timeout)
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
        for item in self._t.server_stream("Fs", "Read", req):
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
            # No end marker = the stream was cut; a short read must
            # never pose as the whole file (marker/hash checks rely
            # on read_stream completeness).
            raise fail("unavailable", "cut-short",
                       "the file stream ended without its end marker",
                       received=received)

    def read(self, machine, path, *, offset=None, length=None, user=None,
             max_bytes=64 * 1024 * 1024) -> bytes:
        """Whole file into memory, capped (default 64MiB): a guest
        file must not OOM the caller; read_stream for larger."""
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) \
                or max_bytes < 0:
            raise ValueError("max_bytes must be an int >= 0")
        parts, total = [], 0
        for chunk in self.read_stream(machine, path, offset=offset,
                                      length=length, user=user):
            total += len(chunk)
            if total > max_bytes:
                raise fail("unavailable", "too-large",
                           f"file over max_bytes={max_bytes}; "
                           "use read_stream", received=total)
            parts.append(chunk)
        return b"".join(parts)

    def read_text(self, machine, path, **kw) -> str:
        return self.read(machine, path, **kw).decode()

    def write(self, machine, path, data, *, mode=None, user=None) -> FsEntry:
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
        def requests():
            yield {"start": start}
            for i in range(0, len(raw), 65536):
                yield {"chunk": {"bytes": raw[i:i + 65536]}}
        entry = None
        for item in self._t.bidi("Fs", "Write", requests()):
            entry = item
        if not isinstance(entry, dict) or not entry:
            raise fail("unavailable", "bad-response",
                       "file write stream ended without an entry")
        return FsEntry.from_wire(entry)

    def stat(self, machine, path, *, user=None) -> FsEntry:
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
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
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
        out = []
        for w in self._t.server_stream("Fs", "List", req):
            if len(out) >= 100_000:
                raise fail("unavailable", "too-large",
                           "directory listing over 100000 entries")
            out.append(FsEntry.from_wire(w))
        return out

    def mkdir(self, machine, path, *, mode=None, user=None):
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if mode is not None:
            if isinstance(mode, bool) or not isinstance(mode, int) \
                    or not 0 <= mode <= 0o7777:
                raise ValueError("mode must be an int in 0..0o7777")
            req["mode"] = mode
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
        self._t.unary("Fs", "Mkdir", req)

    def remove(self, machine, path, *, recursive=None, user=None):
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if recursive is not None:
            # recursive="false" is truthy: a string must never turn
            # a single-file remove into a recursive delete.
            req["recursive"] = _strict_bool(recursive, "recursive")
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
        self._t.unary("Fs", "Remove", req)

    def rename(self, machine, from_path, to_path, *, overwrite=None, user=None):
        req = {"machine": ref(machine), "from": _path_bytes(from_path),
               "to": _path_bytes(to_path)}
        if overwrite is not None:
            req["overwrite"] = _strict_bool(overwrite, "overwrite")
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
        return FsEntry.from_wire(self._t.unary("Fs", "Rename", req))

    def realpath(self, machine, path, *, user=None) -> str:
        req = {"machine": ref(machine), "path": _path_bytes(path)}
        if user is not None:
            req["user"] = _bounded_str(user, "user", max_len=128)
        ans = self._t.unary("Fs", "Realpath", req)
        p = ans.get("path", b"")
        return p.decode(errors="surrogateescape") if isinstance(p, (bytes, bytearray)) else _b64(p).decode(errors="surrogateescape")


def _b64(value) -> bytes:
    import base64
    import binascii
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        try:
            return base64.b64decode(value, validate=True)
        except binascii.Error as exc:
            raise fail("unavailable", "bad-response",
                       "wire bytes field is not valid base64") from exc
    # bytes(5) is five zero bytes: an int wire value must never
    # silently become file/exec content.
    raise fail("unavailable", "bad-response",
               f"wire bytes field has type {type(value).__name__}")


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
            body = device.get(kind) if isinstance(device, dict) else None
            if isinstance(body, dict) and body.get("name") == name:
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

    def __init__(self, t: Transport, points: Points):
        self._t, self._points = t, points
        self.fs = MachineFs(t)

    def create(self, *, from_, wait=False, arrival=False, timeout=None,
               **options):
        """wait=True returns the running Machine (legacy); arrival=True
        returns an Arrival (TS wait semantics). See _wait_arrival."""
        _strict_bool(wait, "wait"); _strict_bool(arrival, "arrival")
        _deadline(timeout)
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
        _strict_bool(wait, "wait"); _strict_bool(arrival, "arrival")
        _deadline(timeout)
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
            extra["force"] = _strict_bool(force, "force")
        if grace is not None:
            if isinstance(grace, bool) or not isinstance(grace, int) \
                    or not 0 <= grace <= 86400:
                raise ValueError("grace must be an int in 0..86400")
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
        _strict_bool(wait, "wait")
        point = Point.from_wire(self._t.unary("Machine", "Capture", {
            "machine": ref(machine), **describing(name, labels, tags)}))
        _strict_bool(wait, "wait")
        return self._points.ready(point) if wait else point

    def move(self, machine, *, to=None, held_still_at_most=None,
             wait=False, arrival=False, timeout=None):
        _strict_bool(wait, "wait"); _strict_bool(arrival, "arrival")
        _deadline(timeout)
        before = self.get(machine) if (wait or arrival) else None
        req = {"machine": ref(machine)}
        if to is not None:
            req["to"] = _bounded_str(to, "to (node name)")
        if held_still_at_most is not None:
            if isinstance(held_still_at_most, bool) \
                    or not isinstance(held_still_at_most, int) \
                    or held_still_at_most < 0:
                raise ValueError("held_still_at_most must be an int >= 0")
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
            req["silent"] = _strict_bool(silent, "silent")
        return Machine.from_wire(self._t.unary("Machine", "Back", req))

    def resize(self, machine, *, cpus=None, memory=None):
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
            "machine": ref(machine),
            "name": _bounded_str(name, "device name", max_len=128)}))

    def set_egress(self, machine, net, egress):
        return Machine.from_wire(self._t.unary("Machine", "Egress", {
            "machine": ref(machine),
            "net": _bounded_str(net, "net name", max_len=128),
            "egress": egress_in(egress)}))

    def set_names(self, machine, net, names):
        return Machine.from_wire(self._t.unary("Machine", "Names", {
            "machine": ref(machine),
            "net": _bounded_str(net, "net name", max_len=128),
            "names": [_hostname(n, "net name") for n in
                      _str_list(names, "names", max_items=128,
                                max_len=253)]}))

    def until(self, machine, phase, *, timeout=None, poll_interval=0.25):
        """Wait until the machine is in phase; returns it, or timed-out.
        (Arrival-judged waits live on the lifecycle calls: arrival=True.)"""
        if phase not in ("stopped", "running", "paused", "hibernated"):
            raise ValueError(f"bad phase: {phase!r}")
        deadline, poll_interval = _deadline(timeout, poll_interval)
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
        _strict_bool(refollow, "refollow")
        if after is not None and (isinstance(after, bool)
                or not isinstance(after, int) or after < 0):
            raise ValueError("after must be an int >= 0")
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
        spec = _exec_spec(command, cwd=cwd, env=env, user=user,
                          timeout=timeout, keep=keep, as_=as_,
                          terminal=terminal)
        return Process(self._t, "Exec",
                       {"start": {"machine": ref(machine), "exec": spec}})

    def join(self, machine, as_) -> Process:
        """Attach to a kept command by name (TS join)."""
        as_ = _bounded_str(as_, "as (exec name)")
        return Process(self._t, "Join",
                       {"start": {"machine": ref(machine), "exec": as_}})

    def connect(self, machine, *, shell="/bin/sh", user=None,
                terminal=(80, 24)) -> Process:
        """TS connect: spawn a shell on a terminal."""
        return self.spawn(machine, [shell], user=user, terminal=terminal)

    def tunnel(self, machine, port=None, *, address=None,
               socket=None) -> Duplex:
        """TS tunnel(port); address/socket are proto-allowed extensions."""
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
        return Duplex(self._t, "Inside", "Tunnel", [start], field="chunk")

    def service(self, machine, service) -> GuestChannel:
        """Channel to a guest service running in the machine (TS service)."""
        return GuestChannel(self._t, machine,
                            _bounded_str(service, "service name"))

    def set_environment(self, machine, environment):
        return Machine.from_wire(self._t.unary("Inside", "Environment", {
            "machine": ref(machine),
            "environment": environment_in(environment)}))

    def set_env(self, machine, name, value):
        name = _bounded_str(name, "env name", max_len=256)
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
        found = False
        for entry in services:
            if entry["service"] == service:
                entry["config"] = config
                found = True
        if not found:
            raise fail("missing", "no-such-service",
                       f"machine has no service {service!r} to configure",
                       service=service if isinstance(service, str) else None)
        return self._set_services(machine, services)

    def remove_service(self, machine, service):
        current = self.get(machine)
        services = [s for s in services_out(
            (current.raw.get("inside") or {}).get("services"))
            if s["service"] != service]
        return self._set_services(machine, services)

    def add_cpu(self, machine, count=1):
        current = self.get(machine)
        return self.resize(machine, cpus=current.cpus + _positive_int(count, 'count'))

    def remove_cpu(self, machine, count=1):
        current = self.get(machine)
        return self.resize(machine, cpus=current.cpus - _positive_int(count, 'count'))

    def add_memory(self, machine, amount):
        current = self.get(machine)
        return self.resize(machine, memory=current.memory + _positive_int(amount, 'amount'))

    def remove_memory(self, machine, amount):
        current = self.get(machine)
        return self.resize(machine, memory=current.memory - _positive_int(amount, 'amount'))

    def exec(self, machine, command: Iterable[str], *, input=None, cwd=None,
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
        requests = [{"start": {"machine": ref(machine), "exec": exec_req}}]
        if input is not None:
            data = bytes_in(input, "exec input")
            requests.append({"typed": {"bytes": data}})
        requests.append({"typed": {"end": True}})
        output, errors, code = [], [], None
        received = 0
        for item in self._t.bidi("Inside", "Exec", requests):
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
            # Stream cut before exit: code 128 invented here would
            # pose as a real result (transactional commit checks it).
            raise fail("unavailable", "cut-short",
                       "exec stream ended without an exit status",
                       received=received)
        return ExecResult(code=code, output=b"".join(output),
                          errors=b"".join(errors))

    def logs(self, machine, *, follow=None, tail=None):
        req = {"machine": ref(machine)}
        if follow is not None:
            req["follow"] = _strict_bool(follow, "follow")
        if tail is not None:
            if isinstance(tail, bool) or not isinstance(tail, int) \
                    or tail < 0:
                raise ValueError("tail must be an int >= 0")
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
        if endpoint is not None or api_key is not None \
                or session is not None or descriptor_path is not None \
                or timeout is not None:
            raise ValueError(
                "connect(transport=...) takes no endpoint/api_key/"
                "session/descriptor_path/timeout; they would be "
                "silently ignored")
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
    _client: "Client" = field(repr=False)
    _pairing: str = field(repr=False)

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
        if endpoint is not None or descriptor_path is not None \
                or timeout is not None:
            raise ValueError(
                "sign_in(transport=...) takes no endpoint/"
                "descriptor_path/timeout")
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
        if not all(isinstance(pairing.get(k), str) and pairing[k]
                   for k in ("code", "at", "pairing")):
            raise fail("unavailable", "bad-response",
                       "pairing answer is missing code/at/pairing")
    except BaseException:
        client.close()
        raise
    return SignIn(code=pairing["code"], at=pairing["at"],
                  _client=client, _pairing=pairing["pairing"])
