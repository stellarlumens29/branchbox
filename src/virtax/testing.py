"""Testing doubles, mirroring TS ``virtax/testing``: a handler fake at the
wire, plus a small stateful in-memory control plane for the core surface
(network/disk/point/machine/inside-exec/fs). It is a test double, not a
virtax cluster: phases flip instantly, exec is simulated by handlers you
register (default: echo-style canned answers), files live in dicts.
"""
from __future__ import annotations

import itertools
from typing import Callable

from .errors import fail


def _streaming(fn):
    """Mark a bidi handler interactive: it receives a request iterator
    and answers as requests arrive instead of after the list closes."""
    def wrap(requests):
        yield from fn(requests)
    wrap.streaming = True
    return wrap


class FakeTransport:
    """Record calls; answer from handlers keyed by (service, method)."""

    def __init__(self, handlers: dict | None = None):
        self.handlers: dict[tuple[str, str], Callable] = dict(handlers or {})
        self.calls: list[tuple[str, str, dict]] = []

    def on(self, service, method, handler):
        self.handlers[(service, method)] = handler
        return handler

    def _handler(self, service, method):
        try:
            return self.handlers[(service, method)]
        except KeyError:
            raise fail("invalid", "not-in-api",
                       f"{service}.{method} has no fake handler") from None

    def unary(self, service, method, request):
        self.calls.append((service, method, request))
        return self._handler(service, method)(request)

    def server_stream(self, service, method, request):
        self.calls.append((service, method, request))
        yield from self._handler(service, method)(request)

    def bidi(self, service, method, requests):
        handler = self._handler(service, method)
        if getattr(handler, "streaming", False):
            # interactive handler: consumes requests as they arrive,
            # answers as it goes (console/tunnel/spawn in InMemoryControl)
            recorded = []

            def tapped():
                for request in requests:
                    recorded.append(request)
                    yield request

            self.calls.append((service, method, {"requests": recorded}))
            yield from handler(tapped())
            return
        reqs = list(requests)
        self.calls.append((service, method, {"requests": reqs}))
        yield from handler(reqs)

    def close(self):
        pass


class AsyncFakeTransport:
    def __init__(self, sync: FakeTransport):
        self._sync = sync
        self.calls = sync.calls

    async def unary(self, service, method, request):
        return self._sync.unary(service, method, request)

    async def server_stream(self, service, method, request):
        for item in self._sync.server_stream(service, method, request):
            yield item

    async def bidi(self, service, method, requests):
        handler = self._sync.handlers.get((service, method))
        if handler is None or not getattr(handler, "streaming", False):
            reqs = [r async for r in requests]
            for item in self._sync.bidi(service, method, reqs):
                yield item
            return
        # bridge the sync streaming handler on a thread so async callers
        # can write, read the answer, then write again
        import asyncio
        import queue
        import threading
        loop = asyncio.get_running_loop()
        in_q: queue.Queue = queue.Queue(maxsize=256)
        out_q: asyncio.Queue = asyncio.Queue(maxsize=256)
        recorded = []
        self._sync.calls.append((service, method, {"requests": recorded}))

        def request_iter():
            while True:
                item = in_q.get()
                if item is None:
                    return
                recorded.append(item)
                yield item

        def run():
            def emit(item):
                # Bounded: block the handler thread (backpressure)
                # instead of piling answers into the loop queue.
                asyncio.run_coroutine_threadsafe(
                    out_q.put(item), loop).result()
            try:
                for answer in handler(request_iter()):
                    emit(answer)
                emit(None)
            except BaseException as error:
                emit(error)

        threading.Thread(target=run, daemon=True,
                         name="virtax-fake-bidi").start()

        async def pump_in():
            async def put(item):
                while True:
                    try:
                        in_q.put_nowait(item)
                        return
                    except queue.Full:
                        await asyncio.sleep(0.01)
            try:
                async for request in requests:
                    await put(request)
            finally:
                await put(None)

        pump = asyncio.ensure_future(pump_in())
        try:
            while True:
                item = await out_q.get()
                if item is None:
                    return
                if isinstance(item, BaseException):
                    raise item
                yield item
        finally:
            pump.cancel()

    async def close(self):
        pass


class InMemoryControl(FakeTransport):
    """Stateful core fake. ``exec_handler(machine_id, command, stdin)`` may
    return (code, output_bytes, error_bytes); default answers code 0 with
    the joined command as output, so demos show something deterministic."""

    def __init__(self, exec_handler=None):
        super().__init__()
        self.exec_handler = exec_handler
        self._ids = itertools.count(1)
        self.networks: dict[str, dict] = {}
        self.disks: dict[str, dict] = {}
        self.points: dict[str, dict] = {}
        self.machines: dict[str, dict] = {}
        self.files: dict[str, dict[str, bytes]] = {}
        self.dirs: dict[str, set[str]] = {}
        # Point contents frozen at capture time, like a real point:
        # later writes to the source machine must not leak into forks.
        self.point_files: dict[str, dict[str, bytes]] = {}
        self.point_dirs: dict[str, set[str]] = {}
        # ingress / identity / cluster state (see _install_extended)
        self.ranges: dict[str, dict] = {
            "ports": {"name": "ports", "use": "RANGE_USE_PORTS",
                      "blocks": ["203.0.113.10/32"],
                      "only": [{"from": 30000, "to": 32767}], "held": []},
            "hosts": {"name": "hosts", "use": "RANGE_USE_HOSTS",
                      "blocks": ["203.0.113.10/32"], "held": []},
        }
        self.ports: dict[str, dict] = {}
        self.gateways: dict[str, dict] = {}
        self.hosts: dict[str, dict] = {}
        self.zones: dict[str, dict] = {}
        self.stores: dict[str, dict] = {}
        self.secret_values: dict[str, dict[str, bytes]] = {}
        self.credentials: dict[str, dict] = {}
        self.certificates: dict[str, dict] = {}
        self.issuers: dict[str, dict] = {
            "cluster-ca": {"ca": {"name": "cluster-ca", "days": 90}},
            "lets-encrypt": {"acme": {
                "name": "lets-encrypt",
                "directory": "https://acme.example.com/directory",
                "challenges": ["CHALLENGE_HTTP_01", "CHALLENGE_DNS_01"]}},
        }
        self.default_issuer = "cluster-ca"
        self.controls: dict[str, dict] = {
            "ctl-0": {"name": "ctl-0", "at": "10.0.0.1", "build": "fake-1",
                      "applies": {"from": 1, "to": 8},
                      "has": {"architecture": "ARCHITECTURE_X86_64"}},
        }
        self.members: dict[str, dict] = {
            "worker-0": self._member_wire("worker", "worker-0", "10.0.0.2"),
            "ingress-0": self._member_wire("ingress", "ingress-0", "10.0.0.3"),
        }
        self.leader = "ctl-0"
        self.events: list[dict] = []
        self.keys: dict[str, dict] = {}
        self.guest_services: dict[str, dict] = {}
        self.host_services: dict[str, dict] = {}
        self.person = {"id": "person-1", "email": "fake@example.com",
                       "name": "Fake Person"}
        self._next_port = 30000
        self.cluster_id = "fake-cluster"
        self.license_state: dict = {"cluster": self.cluster_id, "none": {}}
        self.kept_execs: dict[tuple[str, str], dict] = {}
        self._install()
        self._install_extended()

    def _id(self, prefix):
        return f"{prefix}_{next(self._ids):06d}"

    @staticmethod
    def _described(req):
        d = req.get("described") or {}
        out = {}
        if d.get("name"):
            out["name"] = d["name"]
        if d.get("labels"):
            out["labels"] = d["labels"].get("labels", {})
        if d.get("tags"):
            out["tags"] = d["tags"].get("tags", [])
        return out

    def _install(self):
        h = self.handlers
        h[("Network", "Create")] = self._net_create
        h[("Network", "Get")] = lambda r: self._get(self.networks, r["network"], "network")
        h[("Network", "List")] = lambda r: {"networks": list(self.networks.values())}
        h[("Network", "Update")] = self._net_update
        h[("Network", "Remove")] = lambda r: self._remove(self.networks, r["network"])
        for method in ("Create", "FromImage", "FromUrl", "Copy"):
            h[("Disk", method)] = lambda r, m=method: self._disk_make(m, r)
        h[("Disk", "Get")] = lambda r: self._get(self.disks, r["disk"], "disk")
        h[("Disk", "Ready")] = lambda r: self._get(self.disks, r["disk"], "disk")
        h[("Disk", "List")] = lambda r: {"disks": list(self.disks.values())}
        h[("Disk", "Grow")] = self._disk_grow
        h[("Disk", "Update")] = self._disk_update
        h[("Disk", "Pin")] = lambda r: self._get(self.disks, r["disk"], "disk")
        h[("Disk", "Unpin")] = lambda r: self._get(self.disks, r["disk"], "disk")
        h[("Disk", "Remove")] = lambda r: self._remove(self.disks, r["disk"])
        h[("Point", "Get")] = lambda r: self._get(self.points, r["point"], "point")
        h[("Point", "Ready")] = lambda r: self._get(self.points, r["point"], "point")
        h[("Point", "List")] = lambda r: {"points": [
            p for p in self.points.values()
            if not r.get("of") or p["of"] == r["of"]]}
        h[("Point", "Update")] = self._point_update
        h[("Point", "Pin")] = lambda r: self._get(self.points, r["point"], "point")
        h[("Point", "Unpin")] = lambda r: self._get(self.points, r["point"], "point")
        h[("Point", "Remove")] = lambda r: self._remove(self.points, r["point"])
        h[("Machine", "Create")] = self._machine_create
        h[("Machine", "Get")] = lambda r: self._get(self.machines, r["machine"], "machine")
        h[("Machine", "List")] = self._machine_list
        h[("Machine", "Update")] = self._machine_update
        h[("Machine", "Remove")] = self._machine_remove
        for rpc, phase in (("Start", "PHASE_RUNNING"), ("Stop", "PHASE_STOPPED"),
                           ("Pause", "PHASE_PAUSED"), ("Resume", "PHASE_RUNNING"),
                           ("Hibernate", "PHASE_HIBERNATED"),
                           ("Wake", "PHASE_RUNNING")):
            h[("Machine", rpc)] = lambda r, p=phase: self._phase(r, p)
        h[("Machine", "Capture")] = self._capture
        h[("Machine", "Move")] = self._machine_move
        h[("Machine", "Back")] = self._machine_back
        h[("Machine", "Console")] = _streaming(self._console)
        h[("Machine", "Moving")] = self._moving
        h[("License", "Install")] = self._license_install
        h[("License", "Get")] = lambda r: self.license_state
        h[("License", "Remove")] = self._license_remove
        h[("Inside", "Join")] = _streaming(self._join)
        h[("Inside", "Tunnel")] = _streaming(self._tunnel)
        h[("Inside", "Call")] = _streaming(self._call)
        h[("Inside", "Environment")] = self._environment
        h[("Inside", "Services")] = self._services
        h[("Machine", "Resize")] = self._resize
        h[("Machine", "Plug")] = self._plug
        h[("Machine", "Unplug")] = self._unplug
        h[("Machine", "Egress")] = self._egress
        h[("Machine", "Names")] = lambda r: self._get(self.machines, r["machine"], "machine")
        h[("Inside", "Exec")] = _streaming(self._exec)
        h[("Inside", "Logs")] = lambda r: iter([])
        h[("Fs", "Read")] = self._fs_read
        h[("Fs", "Write")] = self._fs_write
        h[("Fs", "Stat")] = self._fs_stat
        h[("Fs", "List")] = self._fs_list
        h[("Fs", "Mkdir")] = self._fs_mkdir
        h[("Fs", "Remove")] = self._fs_remove
        h[("Fs", "Rename")] = self._fs_rename
        h[("Fs", "Realpath")] = lambda r: {"path": r["path"]}

    # -- helpers ---------------------------------------------------------
    def _get(self, table, key, kind):
        try:
            return table[key]
        except KeyError:
            raise fail("missing", f"no-such-{kind}",
                       f"no such {kind}: {key}") from None

    def _remove(self, table, key):
        table.pop(key, None)
        return {"removed": key}

    def _net_create(self, req):
        nid = self._id("net")
        wire = {"id": nid, **self._described(req)}
        if req.get("range"):
            wire["range"] = req["range"]
        self.networks[nid] = wire
        self._event("network_created", {"network": nid})
        return wire

    def _net_update(self, req):
        wire = self._get(self.networks, req["network"], "network")
        wire.update(self._described(req))
        return wire

    def _disk_make(self, method, req):
        did = self._id("dsk")
        wire = {"id": did, "size": int(req.get("size", 0)), "ready": True,
                "frozen": False, **self._described(req)}
        if method == "FromImage":
            wire["says"] = {"image": req["image"], "command": [], "args": [],
                            "env": {}}
        if method == "Copy":
            src = self._get(self.disks, req["disk"], "disk")
            wire["size"] = src["size"]
            if "says" in src:
                wire["says"] = dict(src["says"])
        self.disks[did] = wire
        self._event("disk_created", {"disk": did})
        self._event("disk_ready", {"disk": did})
        return wire

    def _disk_grow(self, req):
        wire = self._get(self.disks, req["disk"], "disk")
        wire["size"] = int(req["size"])
        return wire

    def _disk_update(self, req):
        wire = self._get(self.disks, req["disk"], "disk")
        wire.update(self._described(req))
        return wire

    def _point_update(self, req):
        wire = self._get(self.points, req["point"], "point")
        wire.update(self._described(req))
        return wire

    def _machine_create(self, req):
        mid = self._id("mch")
        start = req.get("start") or {}
        devices = list(req.get("devices") or [])
        if "point" in start:
            point = self._get(self.points, start["point"]["point"], "point")
            kind = (point.get("shape") or {}).get("kind", "KIND_OCI")
            boot = start["point"]["disk"]
            shape = dict(point.get("shape") or {})
            files = dict(self.point_files.get(
                point["id"], self.files.get(point["of"], {})))
            dirs = set(self.point_dirs.get(
                point["id"], self.dirs.get(point["of"], set())))
        else:
            kind = "KIND_EFI" if "efi" in start else "KIND_OCI"
            body = start.get("efi") or start.get("oci") or {}
            boot = body.get("disk", "")
            size = body.get("size") or {}
            shape = {"kind": kind, "cpus": size.get("cpus", 1),
                     "memory": size.get("memory", 1024 ** 3)}
            files = {}
            dirs = set()
        shape["kind"] = kind
        shape["devices"] = [{"block": {"name": "boot", "disk": boot}}] + devices
        wire = {"id": mid, "shape": shape, "phase": "PHASE_RUNNING",
                "wanted": "PHASE_RUNNING", "on": req.get("on", "worker-0"),
                **self._described(req)}
        if req.get("inside"):
            import copy
            wire["inside"] = copy.deepcopy(req["inside"])
        self.machines[mid] = wire
        self.files[mid] = files
        self.dirs[mid] = dirs
        self._event("machine_created", {"machine": mid})
        return wire

    def _machine_list(self, req):
        out = list(self.machines.values())
        if req.get("network"):
            out = [m for m in out if any(
                (d.get("net") or {}).get("network") == req["network"]
                for d in m["shape"]["devices"])]
        return {"machines": out}

    def _machine_update(self, req):
        wire = self._get(self.machines, req["machine"], "machine")
        wire.update(self._described(req))
        return wire

    def _machine_remove(self, req):
        wire = self.machines.pop(req["machine"], None)
        left = []
        if wire:
            left = [(d.get("block") or {}).get("disk")
                    for d in wire["shape"]["devices"] if d.get("block")]
        self.files.pop(req["machine"], None)
        self.dirs.pop(req["machine"], None)
        self._event("machine_removed", {"machine": req["machine"]})
        return {"removed": req["machine"], "left": [d for d in left if d]}

    def _phase(self, req, phase):
        wire = self._get(self.machines, req["machine"], "machine")
        wire["phase"] = phase
        wire["wanted"] = phase
        wire.pop("called_off", None)
        self._event("machine_phase", {"machine": req["machine"],
                                      "phase": phase})
        return {"machine": req["machine"], "wanted": phase}

    def _capture(self, req):
        machine = self._get(self.machines, req["machine"], "machine")
        pid = self._id("pnt")
        disks = [{"name": (d.get("block") or {}).get("name"),
                  "disk": (d.get("block") or {}).get("disk")}
                 for d in machine["shape"]["devices"] if d.get("block")]
        wire = {"id": pid, "of": req["machine"], "ready": True,
                "shape": dict(machine["shape"]), "disks": disks,
                **self._described(req)}
        self.points[pid] = wire
        self.point_files[pid] = dict(self.files.get(req["machine"], {}))
        self.point_dirs[pid] = set(self.dirs.get(req["machine"], set()))
        self._event("point_captured", {"point": pid, "of": req["machine"]})
        self._event("point_ready", {"point": pid, "of": req["machine"]})
        return wire

    def _resize(self, req):
        wire = self._get(self.machines, req["machine"], "machine")
        if req.get("cpus"):
            wire["shape"]["cpus"] = req["cpus"]
        if req.get("memory"):
            wire["shape"]["memory"] = req["memory"]
        return wire

    def _plug(self, req):
        wire = self._get(self.machines, req["machine"], "machine")
        wire["shape"]["devices"].append(req["device"])
        return wire

    def _unplug(self, req):
        wire = self._get(self.machines, req["machine"], "machine")
        wire["shape"]["devices"] = [
            d for d in wire["shape"]["devices"]
            if (d.get("block") or d.get("net") or {}).get("name") != req["name"]]
        return wire

    def _egress(self, req):
        wire = self._get(self.machines, req["machine"], "machine")
        for d in wire["shape"]["devices"]:
            if (d.get("net") or {}).get("name") == req["net"]:
                d["net"]["egress"] = req["egress"]
        return wire

    def _exec(self, requests):
        """Streaming: typed bytes echo back as output as they arrive; with
        no input the joined command answers on end (deterministic demo).
        A registered exec_handler still sees the whole stdin at end."""
        first = next(requests, None)
        if first is None:
            return
        start = first["start"]
        machine_id = start["machine"]
        self._get(self.machines, machine_id, "machine")
        spec = start["exec"]
        command = spec.get("command") or []
        if spec.get("as") and spec.get("keep"):
            key = (machine_id, spec["as"])
            if key in self.kept_execs:
                raise fail("conflict", "name-taken",
                           "a kept command already has that name",
                           name=spec["as"])
            self.kept_execs[key] = {"command": command}
        stdin = b""
        for request in requests:
            typed = request.get("typed") or {}
            if typed.get("bytes"):
                stdin += typed["bytes"]
                if self.exec_handler is None:
                    yield {"output": typed["bytes"]}
            if typed.get("end"):
                break
            if typed.get("signal"):
                yield {"exited": {"signal": typed["signal"]
                                  .removeprefix("SIGNAL_").lower()}}
                return
        if self.exec_handler is not None:
            code, output, errors = self.exec_handler(machine_id, command, stdin)
            if output:
                yield {"output": output}
            if errors:
                yield {"errors": errors}
            yield {"exited": {"code": code}}
        else:
            if not stdin:
                yield {"output": (" ".join(command) + "\n").encode()}
            yield {"exited": {"code": 0}}

    def _join(self, requests):
        first = next(requests, None)
        if first is None:
            return
        start = first["start"]
        machine_id, name = start["machine"], start.get("exec", "")
        self._get(self.machines, machine_id, "machine")
        kept = self.kept_execs.get((machine_id, name))
        if kept is None:
            raise fail("missing", "no-such-exec",
                       "no kept command has that name", name=name)
        yield {"output": (" ".join(kept["command"]) + "\n").encode()}
        for request in requests:
            typed = request.get("typed") or {}
            if typed.get("bytes"):
                yield {"output": typed["bytes"]}
            if typed.get("end"):
                break
        yield {"exited": {"code": 0}}

    def _console(self, requests):
        first = next(requests, None)
        if first is None:
            return
        self._get(self.machines, first["machine"], "machine")
        for request in requests:
            typed = request.get("typed") or {}
            if typed.get("bytes"):
                yield {"bytes": typed["bytes"]}

    def _tunnel(self, requests):
        first = next(requests, None)
        if first is None:
            return
        self._get(self.machines, first["machine"], "machine")
        for request in requests:
            chunk = request.get("chunk") or {}
            if chunk.get("bytes"):
                yield {"bytes": chunk["bytes"]}

    def _call(self, requests):
        first = next(requests, None)
        if first is None:
            return
        start = first["start"]
        self._get(self.machines, start["machine"], "machine")
        for request in requests:
            chunk = request.get("chunk") or {}
            if chunk.get("bytes"):
                yield {"bytes": chunk["bytes"]}

    def _environment(self, req):
        wire = self._get(self.machines, req["machine"], "machine")
        wire.setdefault("inside", {})["environment"] = req["environment"]
        return wire

    def _services(self, req):
        wire = self._get(self.machines, req["machine"], "machine")
        wire.setdefault("inside", {})["services"] = req["services"]
        return wire

    def _machine_move(self, req):
        wire = self._get(self.machines, req["machine"], "machine")
        origin = wire.get("on", "worker-0")
        dest = req.get("to") or ("worker-1" if origin != "worker-1"
                                 else "worker-0")
        wire["on"] = dest
        wire.pop("moving", None)
        wire.pop("arriving", None)  # fake settles instantly; no go-back window
        wire.pop("called_off", None)
        self._event("machine_moved", {"machine": req["machine"],
                                      "from": origin, "to": dest})
        return {"machine": req["machine"], "wanted": wire["wanted"]}

    def _machine_back(self, req):
        wire = self._get(self.machines, req["machine"], "machine")
        arriving = wire.pop("arriving", None)
        if arriving:
            wire["on"] = arriving.get("from", wire.get("on", "worker-0"))
        wire.pop("moving", None)
        return wire

    def _moving(self, req):
        wire = self._get(self.machines, req["machine"], "machine")
        dest = wire.get("moving")
        if not dest:
            raise fail("conflict", "not-moving",
                       "the machine is not moving", machine=req["machine"])
        origin = wire.get("on", "worker-0")
        for step in ("STEP_PREPARING", "STEP_COPYING_MEMORY",
                     "STEP_SWITCHING_OVER", "STEP_DONE"):
            yield {"machine": req["machine"], "from": origin, "to": dest,
                   "step": step, "remaining": 0}

    def _license_install(self, req):
        text = req.get("text", "")
        if not text.startswith("virtax-lic1_"):
            # never echo the text back: it is the license itself
            raise fail("invalid", "not-taken",
                       "the license was not taken", why="not-a-license")
        self.license_state = {
            "cluster": self.cluster_id,
            "valid": {"license": {
                "id": "lic_fake", "licensee": "Fake Licensee",
                "issued": dict(self._TS),
                "expires": {"seconds": self._TS["seconds"] + 365 * 86400,
                            "nanos": 0},
                "grace": 30, "terms": "TERMS_COMMERCIAL",
                "features": []}}}
        return self.license_state

    def _license_remove(self, req):
        if "none" in self.license_state:
            raise fail("missing", "no-license",
                       "the cluster holds no license")
        self.license_state = {"cluster": self.cluster_id, "none": {}}
        return self.license_state

    # -- extended namespaces --------------------------------------------
    _TS = {"seconds": 1767225600, "nanos": 0}

    @staticmethod
    def _member_wire(kind, name, at):
        wire = {"node": {kind: {"name": name, "at": at}},
                "membership": "MEMBERSHIP_SERVING", "health": "HEALTH_ALIVE",
                "build": "fake-1", "applies": {"from": 1, "to": 8},
                "has": {"architecture": "ARCHITECTURE_X86_64"}}
        if kind == "worker":
            wire.update({"placement": "PLACEMENT_INCLUDED", "cpus": 4,
                         "memory_total": 16 * 1024 ** 3,
                         "memory_in_use": 0, "memory_given": 0})
        return wire

    def _event(self, what, body):
        self.events.append({"at": len(self.events) + 1, "time": dict(self._TS),
                            "what": what, what: body})

    @staticmethod
    def _matching(values, req):
        m = req.get("matching") or {}
        out = list(values)
        if m.get("name"):
            out = [v for v in out if v.get("name") == m["name"]]
        for k, val in (m.get("labels") or {}).items():
            out = [v for v in out if (v.get("labels") or {}).get(k) == val]
        for tag in m.get("tags") or []:
            out = [v for v in out if tag in (v.get("tags") or [])]
        return out

    def _update_described(self, table, key, kind, req):
        wire = self._get(table, key, kind)
        wire.update(self._described(req))
        return wire

    def _install_extended(self):
        h = self.handlers
        h[("Range", "Get")] = lambda r: self._get(self.ranges, r["range"], "range")
        h[("Range", "List")] = lambda r: {"ranges": list(self.ranges.values())}
        h[("Port", "Allocate")] = self._port_allocate
        h[("Port", "Get")] = lambda r: self._get(self.ports, r["port"], "port")
        h[("Port", "List")] = lambda r: {"ports": self._matching(
            [p for p in self.ports.values()
             if (not r.get("range") or p["range"] == r["range"])
             and (not r.get("machine")
                  or (p.get("to") or {}).get("machine") == r["machine"])], r)}
        h[("Port", "Update")] = lambda r: self._update_described(
            self.ports, r["port"], "port", r)
        h[("Port", "Point")] = lambda r: self._point_at(self.ports, r["port"], "port", r)
        h[("Port", "Allow")] = lambda r: self._allow(self.ports, r["port"], "port", r)
        h[("Port", "Release")] = lambda r: {"released": self._remove(
            self.ports, r["port"])["removed"]}
        h[("Gateway", "Create")] = self._gateway_create
        h[("Gateway", "Get")] = lambda r: self._get(self.gateways, r["gateway"], "gateway")
        h[("Gateway", "List")] = lambda r: {"gateways": self._matching(
            [g for g in self.gateways.values()
             if (not r.get("range") or g["range"] == r["range"])
             and (not r.get("machine") or g.get("to") == r["machine"])], r)}
        h[("Gateway", "Update")] = lambda r: self._update_described(
            self.gateways, r["gateway"], "gateway", r)
        h[("Gateway", "Point")] = lambda r: self._point_at(
            self.gateways, r["gateway"], "gateway", r)
        h[("Gateway", "Allow")] = lambda r: self._allow(
            self.gateways, r["gateway"], "gateway", r)
        h[("Gateway", "Authorize")] = self._gateway_authorize
        h[("Gateway", "Revoke")] = self._gateway_revoke
        h[("Gateway", "Remove")] = lambda r: self._remove(self.gateways, r["gateway"])
        h[("Host", "Create")] = self._host_create
        h[("Host", "Get")] = lambda r: self._get(self.hosts, r["host"], "host")
        h[("Host", "List")] = lambda r: {"hosts": self._matching(
            [x for x in self.hosts.values()
             if (not r.get("machine")
                 or (x.get("to") or {}).get("machine") == r["machine"])
             and (not r.get("certificate")
                  or x.get("certificate") == r["certificate"])], r)}
        h[("Host", "Update")] = lambda r: self._update_described(
            self.hosts, r["host"], "host", r)
        h[("Host", "Point")] = lambda r: self._point_at(self.hosts, r["host"], "host", r)
        h[("Host", "Certify")] = self._host_certify
        h[("Host", "Allow")] = lambda r: self._allow(self.hosts, r["host"], "host", r)
        h[("Host", "ProxyProtocol")] = self._host_proxy
        h[("Host", "Ready")] = lambda r: self._get(self.hosts, r["host"], "host")
        h[("Host", "Remove")] = lambda r: self._remove(self.hosts, r["host"])
        h[("Zone", "Create")] = self._zone_create
        h[("Zone", "Get")] = lambda r: self._get(self.zones, r["zone"], "zone")
        h[("Zone", "List")] = lambda r: {"zones": self._matching(self.zones.values(), r)}
        h[("Zone", "Update")] = lambda r: self._update_described(
            self.zones, r["zone"], "zone", r)
        h[("Zone", "Set")] = self._zone_set
        h[("Zone", "Unset")] = self._zone_unset
        h[("Zone", "Remove")] = lambda r: self._remove(self.zones, r["zone"])
        h[("Issuer", "Get")] = lambda r: {
            "issuer": self._get(self.issuers, r["issuer"], "issuer"),
            "default": r["issuer"] == self.default_issuer}
        h[("Issuer", "List")] = lambda r: {
            "issuers": list(self.issuers.values()), "default": self.default_issuer}
        h[("Certificate", "Given")] = lambda r: self._cert_make("secrets", r)
        h[("Certificate", "Issue")] = lambda r: self._cert_make("issuer", r)
        h[("Certificate", "Get")] = lambda r: self._get(
            self.certificates, r["certificate"], "certificate")
        h[("Certificate", "List")] = lambda r: {"certificates": self._matching(
            [c for c in self.certificates.values()
             if (not r.get("issuer")
                 or (c.get("issuer") or {}).get("issuer") == r["issuer"])
             and (not r.get("covering") or r["covering"] in c.get("hostnames", []))], r)}
        h[("Certificate", "Update")] = lambda r: self._update_described(
            self.certificates, r["certificate"], "certificate", r)
        h[("Certificate", "Ready")] = lambda r: self._get(
            self.certificates, r["certificate"], "certificate")
        h[("Certificate", "Renew")] = lambda r: self._get(
            self.certificates, r["certificate"], "certificate")
        h[("Certificate", "Remove")] = lambda r: self._remove(
            self.certificates, r["certificate"])
        h[("Secret", "CreateStore")] = self._store_create
        h[("Secret", "GetStore")] = lambda r: self._store_wire(r["store"])
        h[("Secret", "ListStores")] = lambda r: {"stores": self._matching(
            [self._store_wire(s) for s in self.stores], r)}
        h[("Secret", "UpdateStore")] = lambda r: self._store_update(r)
        h[("Secret", "Set")] = self._secret_set
        h[("Secret", "SetAll")] = self._secret_set_all
        h[("Secret", "Remove")] = self._secret_remove
        h[("Secret", "RemoveStore")] = self._store_remove
        h[("Secret", "Get")] = self._secret_get
        h[("Secret", "List")] = lambda r: {"secrets": [
            self._secret_seen(r["store"], name)
            for name in sorted(self.secret_values.get(r["store"], {}))]}
        h[("RegistryCredential", "Create")] = self._credential_create
        h[("RegistryCredential", "Get")] = lambda r: self._get(
            self.credentials, r["credential"], "credential")
        h[("RegistryCredential", "List")] = lambda r: {"credentials": self._matching(
            [c for c in self.credentials.values()
             if not r.get("registry") or c["registry"] == r["registry"]], r)}
        h[("RegistryCredential", "Update")] = self._credential_update
        h[("RegistryCredential", "Remove")] = lambda r: self._remove(
            self.credentials, r["credential"])
        h[("GuestService", "Get")] = lambda r: self._get(
            self.guest_services, r["service"], "guest-service")
        h[("GuestService", "List")] = lambda r: {
            "guest_services": list(self.guest_services.values())}
        h[("HostService", "Get")] = lambda r: self._get(
            self.host_services, r["service"], "host-service")
        h[("HostService", "List")] = lambda r: {
            "host_services": list(self.host_services.values())}
        h[("Access", "Provider")] = lambda r: {"issuer": "https://id.example.com"}
        h[("Access", "Begin")] = lambda r: {
            "attempt": "attempt-fake", "at": "https://id.example.com/sign-in"}
        h[("Access", "Finish")] = lambda r: self._session_wire()
        h[("Access", "Pair")] = lambda r: {
            "pairing": "pairing-fake", "code": "123456",
            "at": "https://console.example.com/pair"}
        h[("Access", "Pairing")] = lambda r: {"what": "fake pairing",
                                              "since": dict(self._TS)}
        h[("Access", "Approve")] = lambda r: {"approved": r["code"]}
        h[("Access", "Paired")] = lambda r: self._session_wire()
        h[("Access", "Me")] = lambda r: {"person": dict(self.person),
                                         "with": "session", "session": True}
        h[("Access", "SignOut")] = lambda r: {"signed_out": self.person["id"]}
        h[("Access", "CreateKey")] = self._key_create
        h[("Access", "GetKey")] = lambda r: self._get(self.keys, r["key"], "key")
        h[("Access", "ListKeys")] = lambda r: {
            "keys": self._matching(self.keys.values(), r)}
        h[("Access", "UpdateKey")] = lambda r: self._update_described(
            self.keys, r["key"], "key", r)
        h[("Access", "RevokeKey")] = lambda r: {
            "revoked": self._remove(self.keys, r["key"])["removed"]}
        h[("Cluster", "Nodes")] = lambda r: {
            "controls": list(self.controls.values()),
            "members": list(self.members.values()), "leader": self.leader}
        h[("Cluster", "Node")] = self._node_get
        h[("Cluster", "Join")] = self._node_join
        h[("Cluster", "Drain")] = lambda r: self._membership(r, "MEMBERSHIP_DRAINED")
        h[("Cluster", "Undrain")] = lambda r: self._membership(r, "MEMBERSHIP_SERVING")
        h[("Cluster", "Exclude")] = lambda r: self._placement(r, "PLACEMENT_EXCLUDED")
        h[("Cluster", "Include")] = lambda r: self._placement(r, "PLACEMENT_INCLUDED")
        h[("Cluster", "Leave")] = self._node_leave
        h[("Cluster", "Leadership")] = lambda r: iter(
            [{"leader": self.controls[self.leader]}])
        h[("Cluster", "Events")] = self._events_stream
        h[("Cluster", "Version")] = lambda r: {
            "build": "fake-1", "differing": [], "rules": 8}
        h[("Cluster", "Pool")] = lambda r: {
            "volumes": [{"volume": "pool-0", "size": 64 * 1024 ** 3,
                         "used": 0, "handed": 0, "by": []}],
            "reserve": 1024 ** 3}
        h[("Cluster", "Totals")] = self._totals
        h[("UsageReports", "Get")] = self._usage_get

    def _pick_port(self, req):
        asked = req.get("port") or {}
        if "port" in asked:
            return int(asked["port"])
        if "ports" in asked:
            return int(asked["ports"]["from"])
        port, self._next_port = self._next_port, self._next_port + 1
        return port

    def _point_at(self, table, key, kind, req):
        wire = self._get(table, key, kind)
        if "to" in req and req["to"] is not None:
            wire["to"] = req["to"]
        else:
            wire.pop("to", None)
        return wire

    def _allow(self, table, key, kind, req):
        wire = self._get(table, key, kind)
        if "from" in req:
            wire["from"] = list((req["from"] or {}).get("blocks") or [])
        else:
            wire.pop("from", None)
        return wire

    def _port_allocate(self, req):
        self._get(self.ranges, req["range"], "range")
        pid = self._id("prt")
        wire = {"id": pid, "range": req["range"],
                "address": req.get("address", "203.0.113.10"),
                "port": self._pick_port(req), "protocol": req["protocol"],
                "made": dict(self._TS), **self._described(req)}
        if req.get("to"):
            wire["to"] = req["to"]
        if req.get("from"):
            wire["from"] = list(req["from"].get("blocks") or [])
        self.ports[pid] = wire
        return wire

    def _ssh_key_wire(self, key, users=None, described=None):
        wire = {"id": self._id("shk"), "key": key,
                "fingerprint": "SHA256:fake", "made": dict(self._TS),
                **(described or {})}
        if users:
            wire["users"] = list(users)
        return wire

    def _gateway_create(self, req):
        self._get(self.ranges, req["range"], "range")
        gid = self._id("gtw")
        wire = {"id": gid, "range": req["range"],
                "address": req.get("address", "203.0.113.10"),
                "port": self._pick_port(req), "held": "ingress-0",
                "host_key": {"key": "ssh-ed25519 FAKE", "fingerprint": "SHA256:fake"},
                "keys": [self._ssh_key_wire(
                    k["key"], k.get("users"),
                    {"name": k["name"]} if k.get("name") else None)
                    for k in req.get("keys") or []],
                "made": dict(self._TS), **self._described(req)}
        if req.get("to"):
            wire["to"] = req["to"]
        if req.get("from"):
            wire["from"] = list(req["from"].get("blocks") or [])
        self.gateways[gid] = wire
        return wire

    def _gateway_authorize(self, req):
        gateway = self._get(self.gateways, req["gateway"], "gateway")
        wire = self._ssh_key_wire(req["key"], req.get("users"),
                                  self._described(req))
        gateway["keys"].append(wire)
        return wire

    def _gateway_revoke(self, req):
        gateway = self._get(self.gateways, req["gateway"], "gateway")
        gateway["keys"] = [k for k in gateway["keys"] if k["id"] != req["key"]]
        return {"revoked": req["key"]}

    def _host_create(self, req):
        hid = self._id("hst")
        choice = req.get("certificate") or {}
        wire = {"id": hid, "hostname": req["hostname"],
                "mode": req.get("mode", "MODE_HTTP"),
                "wakes": bool(req.get("wakes")), "dns": "owner",
                "owner": {"addresses": ["203.0.113.10"]},
                "resolves": True, "ready": True, "made": dict(self._TS),
                **self._described(req)}
        if req.get("to"):
            wire["to"] = req["to"]
        if choice.get("certificate"):
            wire["certificate"] = choice["certificate"]
        if req.get("from"):
            wire["from"] = list(req["from"].get("blocks") or [])
        if "proxy_protocol" in req:
            wire["proxy_protocol"] = req["proxy_protocol"]
        self.hosts[hid] = wire
        return wire

    def _host_certify(self, req):
        wire = self._get(self.hosts, req["host"], "host")
        choice = req.get("certificate") or {}
        if choice.get("certificate"):
            wire["certificate"] = choice["certificate"]
        wire["ready"] = True
        return wire

    def _host_proxy(self, req):
        wire = self._get(self.hosts, req["host"], "host")
        wire["proxy_protocol"] = bool(req["on"])
        return wire

    def _zone_create(self, req):
        zid = self._id("zon")
        wire = {"id": zid, "domain": req["domain"],
                "name_servers": ["ns1.example.com", "ns2.example.com"],
                "delegated": False, "records": [], **self._described(req)}
        self.zones[zid] = wire
        return wire

    def _zone_set(self, req):
        wire = self._get(self.zones, req["zone"], "zone")
        record = {"name": req["name"], "kind": req["kind"],
                  "values": list(req.get("values") or []),
                  "ttl": int(req.get("ttl") or 300), "by": "BY_CALLER"}
        wire["records"] = [r for r in wire["records"]
                           if not (r["name"] == record["name"]
                                   and r["kind"] == record["kind"])] + [record]
        return wire

    def _zone_unset(self, req):
        wire = self._get(self.zones, req["zone"], "zone")
        wire["records"] = [r for r in wire["records"]
                           if not (r["name"] == req["name"]
                                   and r["kind"] == req["kind"])]
        return wire

    def _cert_make(self, source, req):
        cid = self._id("crt")
        wire = {"id": cid, "hostnames": list(req.get("hostnames") or []),
                "source": source, "state": "STATE_ISSUED",
                "expires": {"seconds": self._TS["seconds"] + 90 * 86400,
                            "nanos": 0},
                **self._described(req)}
        if source == "issuer":
            self._get(self.issuers, req["issuer"], "issuer")
            wire["issuer"] = {"issuer": req["issuer"]}
        else:
            wire["secrets"] = {"certificate": req["certificate"],
                               "key": req["key"]}
        self.certificates[cid] = wire
        return wire

    def _store_wire(self, store_id):
        wire = dict(self._get(self.stores, store_id, "store"))
        wire["secrets"] = sorted(self.secret_values.get(store_id, {}))
        return wire

    def _store_create(self, req):
        sid = self._id("sto")
        self.stores[sid] = {"id": sid, **self._described(req)}
        self.secret_values[sid] = {
            name: (value if isinstance(value, bytes) else str(value).encode())
            for name, value in (req.get("secrets") or {}).items()}
        return self._store_wire(sid)

    def _store_update(self, req):
        self._get(self.stores, req["store"], "store").update(self._described(req))
        return self._store_wire(req["store"])

    def _store_remove(self, req):
        self.secret_values.pop(req["store"], None)
        return self._remove(self.stores, req["store"])

    def _secret_set(self, req):
        ref = req["secret"]
        self._get(self.stores, ref["store"], "store")
        value = req["value"]
        self.secret_values.setdefault(ref["store"], {})[ref["name"]] = (
            value if isinstance(value, bytes) else str(value).encode())
        return self._store_wire(ref["store"])

    def _secret_set_all(self, req):
        self._get(self.stores, req["store"], "store")
        for name, value in (req.get("secrets") or {}).items():
            self.secret_values.setdefault(req["store"], {})[name] = (
                value if isinstance(value, bytes) else str(value).encode())
        return self._store_wire(req["store"])

    def _secret_remove(self, req):
        ref = req["secret"]
        self.secret_values.get(ref["store"], {}).pop(ref["name"], None)
        return self._store_wire(ref["store"])

    def _secret_seen(self, store, name):
        if name not in self.secret_values.get(store, {}):
            raise fail("missing", "no-such-secret", f"no such secret: {name}")
        used_by = [cid for cid, c in self.credentials.items()
                   if (c.get("secret") or {}).get("store") == store
                   and (c.get("secret") or {}).get("name") == name]
        return {"store": store, "name": name, "set": dict(self._TS),
                "used_by": used_by}

    def _secret_get(self, req):
        return self._secret_seen(req["secret"]["store"], req["secret"]["name"])

    def _credential_create(self, req):
        cid = self._id("rgc")
        wire = {"id": cid, "registry": req["registry"],
                "username": req["username"], "made": dict(self._TS),
                **self._described(req)}
        if req.get("secret"):
            wire["secret"] = req["secret"]
        self.credentials[cid] = wire
        return wire

    def _credential_update(self, req):
        wire = self._get(self.credentials, req["credential"], "credential")
        if req.get("username"):
            wire["username"] = req["username"]
        if req.get("secret"):
            wire["secret"] = req["secret"]
        elif req.get("text"):
            wire.pop("secret", None)
        wire.update(self._described(req))
        return wire

    def _session_wire(self):
        return {"token": "session-fake-token", "person": dict(self.person),
                "until": {"seconds": self._TS["seconds"] + 86400, "nanos": 0}}

    def _key_create(self, req):
        kid = self._id("key")
        wire = {"id": kid, "of": self.person["id"], "made": dict(self._TS),
                **self._described(req)}
        if req.get("expires"):
            wire["expires"] = req["expires"]
        self.keys[kid] = wire
        return {"key": wire, "secret": f"{kid}.fake-secret"}

    def _node_get(self, req):
        if req["node"] in self.members:
            return {"node": "member", "member": self.members[req["node"]]}
        if req["node"] in self.controls:
            return {"node": "control", "control": self.controls[req["node"]]}
        raise fail("missing", "no-such-node", f"no such node: {req['node']}")

    def _node_join(self, req):
        kind = next(iter(req["node"]))
        inner = req["node"][kind]
        wire = self._member_wire(kind, inner["name"], inner["at"])
        self.members[inner["name"]] = wire
        self._event("node_joined", {"node": inner["name"]})
        return wire

    def _membership(self, req, membership):
        wire = self._get(self.members, req["node"], "node")
        wire["membership"] = membership
        self._event("node_membership", {
            "node": req["node"],
            "to": "TO_" + membership.removeprefix("MEMBERSHIP_")})
        return wire

    def _placement(self, req, placement):
        wire = self._get(self.members, req["node"], "node")
        wire["placement"] = placement
        return wire

    def _node_leave(self, req):
        self.members.pop(req["node"], None)
        self._event("node_left", {"node": req["node"]})
        return {"left": req["node"]}

    def _events_stream(self, req):
        after = int(req.get("after") or 0)
        for event in self.events:
            if event["at"] <= after:
                continue
            body = event.get(event["what"]) or {}
            if req.get("machine") and body.get("machine") != req["machine"] \
                    and body.get("of") != req["machine"]:
                continue
            if req.get("node") and body.get("node") != req["node"]:
                continue
            yield event

    def _totals(self, req):
        workers = [m for m in self.members.values() if "worker" in m["node"]]
        return {"workers": len(workers), "machines": len(self.machines),
                "cpus": sum(m.get("cpus", 0) for m in workers),
                "memory": sum(m.get("memory_total", 0) for m in workers),
                "memory_used": sum(m.get("memory_in_use", 0) for m in workers),
                "pool": 64 * 1024 ** 3, "pool_used": 0,
                "by_architecture": [{
                    "architecture": "ARCHITECTURE_X86_64",
                    "workers": len(workers), "machines": len(self.machines),
                    "cpus": sum(m.get("cpus", 0) for m in workers),
                    "memory": sum(m.get("memory_total", 0) for m in workers),
                    "memory_used": 0}]}

    def _usage_get(self, req):
        return {"sent": False, "because": "BECAUSE_NO_CLUSTER_ID",
                "next": {"format": 1, "cluster": "", "release": "fake-1",
                         "commit": "fake", "sent": dict(self._TS),
                         "license": {"state": "none"}, "nodes": [],
                         "controls": len(self.controls),
                         "workers": sum(1 for m in self.members.values()
                                        if "worker" in m["node"]),
                         "ingress": sum(1 for m in self.members.values()
                                        if "ingress" in m["node"]),
                         "worker_cpus": 4, "worker_memory": 16 * 1024 ** 3,
                         "machines": len(self.machines), "machine_cpus": 0,
                         "machine_memory": 0, "disks": len(self.disks),
                         "networks": len(self.networks),
                         "points": len(self.points)}}


    # -- fs --------------------------------------------------------------
    def _fs_entry(self, path, entry_type="ENTRY_TYPE_FILE", size=0):
        name = path.rstrip(b"/").rsplit(b"/", 1)[-1] if isinstance(path, bytes) else path
        mode = 0o755 if entry_type == "ENTRY_TYPE_DIRECTORY" else 0o644
        return {"name": name, "path": path, "type": entry_type, "size": size,
                "mode": mode, "uid": 0, "gid": 0}

    def _add_parents(self, machine, path):
        parts = path.strip("/").split("/")[:-1]
        cur = ""
        for part in parts:
            cur += "/" + part
            self.dirs.setdefault(machine, set()).add(cur)

    def _fs_mkdir(self, req):
        path = req["path"].decode(errors="surrogateescape").rstrip("/") or "/"
        self._add_parents(req["machine"], path + "/x")
        self.dirs.setdefault(req["machine"], set()).add(path)
        return self._fs_entry(req["path"], "ENTRY_TYPE_DIRECTORY")

    def _fs_read(self, req):
        files = self.files.get(req["machine"], {})
        path = req["path"].decode(errors="surrogateescape")
        if path not in files:
            raise fail("missing", "not-found", f"not found: {path}")
        data = files[path]
        offset = int(req.get("offset") or 0)
        length = req.get("length")
        chunk = data[offset:] if length is None else data[offset:offset + int(length)]
        yield {"entry": self._fs_entry(req["path"], size=len(data))}
        yield {"bytes": chunk}
        yield {"end": {"sent": len(chunk)}}

    def _fs_write(self, requests):
        start = requests[0]["start"]
        data = b"".join((r.get("chunk") or {}).get("bytes", b"")
                        for r in requests[1:])
        path = start["path"].decode(errors="surrogateescape")
        self._add_parents(start["machine"], path)
        self.files.setdefault(start["machine"], {})[path] = data
        yield self._fs_entry(start["path"], size=len(data))

    def _fs_stat(self, req):
        files = self.files.get(req["machine"], {})
        path = req["path"].decode(errors="surrogateescape")
        if path in files:
            return self._fs_entry(req["path"], size=len(files[path]))
        if path.rstrip("/") in self.dirs.get(req["machine"], set()) or path == "/":
            return self._fs_entry(req["path"], "ENTRY_TYPE_DIRECTORY")
        raise fail("missing", "not-found", f"not found: {path}")

    def _fs_list(self, req):
        prefix = req["path"].decode(errors="surrogateescape").rstrip("/") + "/"
        children = {}
        for path in self.dirs.get(req["machine"], set()):
            if path.startswith(prefix) and "/" not in path[len(prefix):]:
                children[path] = self._fs_entry(path.encode(),
                                                "ENTRY_TYPE_DIRECTORY")
        for path, data in self.files.get(req["machine"], {}).items():
            if path.startswith(prefix):
                rest = path[len(prefix):]
                if "/" in rest:      # implicit parent directory
                    sub = prefix + rest.split("/", 1)[0]
                    children.setdefault(sub, self._fs_entry(
                        sub.encode(), "ENTRY_TYPE_DIRECTORY"))
                else:
                    children[path] = self._fs_entry(path.encode(),
                                                    size=len(data))
        for path in sorted(children):
            yield children[path]

    def _fs_remove(self, req):
        path = req["path"].decode(errors="surrogateescape").rstrip("/")
        files = self.files.get(req["machine"], {})
        dirs = self.dirs.get(req["machine"], set())
        files.pop(path, None)
        if req.get("recursive"):
            for p in [p for p in files if p.startswith(path + "/")]:
                del files[p]
            for d in [d for d in dirs if d == path or d.startswith(path + "/")]:
                dirs.discard(d)
        else:
            dirs.discard(path)
        return {"removed": req["path"]}

    def _fs_rename(self, req):
        files = self.files.setdefault(req["machine"], {})
        dirs = self.dirs.setdefault(req["machine"], set())
        src = req["from"].decode(errors="surrogateescape").rstrip("/")
        dst = req["to"].decode(errors="surrogateescape").rstrip("/")
        if src in dirs:
            for d in [d for d in dirs if d == src or d.startswith(src + "/")]:
                dirs.discard(d); dirs.add(dst + d[len(src):])
            for p in [p for p in files if p.startswith(src + "/")]:
                files[dst + p[len(src):]] = files.pop(p)
            return self._fs_entry(req["to"], "ENTRY_TYPE_DIRECTORY")
        files[dst] = files.pop(src, b"")
        return self._fs_entry(req["to"], size=len(files[dst]))
