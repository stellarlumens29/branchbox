"""Typed resources parsed from wire dicts (snake_case, enum strings).

Parsers are tolerant: unknown wire fields land in ``raw`` so a newer cluster
never breaks an older SDK, mirroring the TS SDK's forward-compat stance.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

Phase = Literal["stopped", "running", "paused", "hibernated"]
Kind = Literal["oci", "efi"]


def _unit(n, what):
    if isinstance(n, bool) or not isinstance(n, int) or n < 0:
        raise ValueError(f"{what}(n) needs an int n >= 0, not {n!r}")
    return n


def MiB(n: int) -> int:
    return _unit(n, "MiB") * 1024 ** 2


def GiB(n: int) -> int:
    return _unit(n, "GiB") * 1024 ** 3


def _bool(value) -> bool:
    """Wire bool, exactly: the string "false" is truthy and must
    never read as ready/frozen/delegated."""
    return value is True


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value, cap=1024) -> list:
    return value[:cap] if isinstance(value, list) else []


def _strs(value, cap=256) -> list:
    return [v for v in _list(value, cap) if isinstance(v, str)]


def _word(value: Any, prefix: str) -> str:
    if not isinstance(value, str):
        return ""
    upper = prefix.upper() + "_"
    bare = value[len(upper):] if value.startswith(upper) else value
    return bare.lower().replace("_", "-")


def _point_disks(value: Any) -> dict[str, str]:
    """Real wire: [{name, disk}, ...]; tolerate a plain {name: disk} map.
    Malformed/duplicate entries degrade to skipped, never overwrite
    the boot disk identity with a later duplicate."""
    out: dict[str, str] = {}
    if isinstance(value, dict):
        items = list(value.items())[:256]
        for name, disk in items:
            if isinstance(name, str) and name and name not in out \
                    and isinstance(disk, str):
                out[name] = disk
        return out
    if not isinstance(value, list):
        return out
    for entry in value[:256]:
        if isinstance(entry, dict) and isinstance(entry.get("name"), str) \
                and entry["name"] and entry["name"] not in out:
            disk = entry.get("disk") or entry.get("id") or ""
            out[entry["name"]] = disk if isinstance(disk, str) else ""
    return out


def _described(wire: dict) -> dict:
    out: dict[str, Any] = {}
    if isinstance(wire.get("name"), str) and wire["name"]:
        out["name"] = wire["name"][:512]
    labels = wire.get("labels")
    if isinstance(labels, dict) and labels:
        out["labels"] = {k[:128]: v[:512]
                         for k, v in list(labels.items())[:128]
                         if isinstance(k, str) and isinstance(v, str)}
    tags = wire.get("tags")
    if isinstance(tags, list) and tags:
        out["tags"] = [t[:128] for t in tags[:128]
                       if isinstance(t, str)]
    return out


@dataclass
class Network:
    id: str
    name: str | None = None
    labels: dict[str, str] | None = None
    tags: list[str] | None = None
    range: str | None = None
    extern: dict | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w: dict) -> "Network":
        return cls(id=w["id"], range=w.get("range") or None,
                   extern=w.get("extern"), raw=w, **_described(w))


@dataclass
class Disk:
    id: str
    size: int = 0
    ready: bool = False
    frozen: bool = False
    name: str | None = None
    labels: dict[str, str] | None = None
    tags: list[str] | None = None
    waiting: str | None = None
    doubtful: str | None = None
    architecture: str | None = None
    pinned: dict | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w: dict) -> "Disk":
        arch = w.get("architecture")
        return cls(
            id=w["id"], size=_int(w.get("size")), ready=_bool(w.get("ready")),
            frozen=_bool(w.get("frozen")), waiting=w.get("waiting") or None,
            doubtful=w.get("doubtful") or None,
            architecture=_word(arch, "architecture") if arch else None,
            pinned=w.get("pinned"), raw=w, **_described(w))


@dataclass
class Point:
    id: str
    of: str = ""
    kind: str = "oci"
    disks: dict[str, str] = field(default_factory=dict)
    ready: bool = False
    failed: str | None = None
    name: str | None = None
    labels: dict[str, str] | None = None
    tags: list[str] | None = None
    shape: dict = field(default_factory=dict)
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w: dict) -> "Point":
        shape = w.get("shape") if isinstance(w.get("shape"), dict) else {}
        return cls(
            id=w["id"], of=w.get("of", ""), kind=_word(shape.get("kind", "oci"), "kind"),
            disks=_point_disks(w.get("disks")), ready=_bool(w.get("ready")),
            failed=w.get("failed") or None, shape=shape, raw=w, **_described(w))


@dataclass
class Image:
    """What ``machine.create(from_=...)`` takes: oci/efi image or a resume."""
    kind: str                       # "oci" | "efi"
    disk: str
    point: str | None = None        # set when resuming from a point
    reference: str | None = None
    digest: str | None = None
    defaults: dict = field(default_factory=dict)

    @property
    def is_resume(self) -> bool:
        return self.point is not None


@dataclass
class Machine:
    id: str
    kind: str = "oci"
    phase: str = "stopped"
    wanted: str = "stopped"
    cpus: int = 1
    memory: int = 0
    on: str = ""
    name: str | None = None
    labels: dict[str, str] | None = None
    tags: list[str] | None = None
    devices: list[dict] = field(default_factory=list)
    command: list[str] = field(default_factory=list)
    args: list[str] = field(default_factory=list)
    waiting: str | None = None
    moving: str | None = None            # worker it is moving to
    arriving_from: str | None = None     # worker it came from, may go back
    held_still_at_most: int | None = None
    called_off: dict | None = None       # {doing, why, at}
    env: dict = field(default_factory=dict)       # name -> str | SecretRef dict
    services: list = field(default_factory=list)  # [{service, config?}]
    ended: dict | None = None            # {code} | {signal}
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w: dict) -> "Machine":
        shape = w.get("shape") if isinstance(w.get("shape"), dict) else {}
        inside = w.get("inside") if isinstance(w.get("inside"), dict) else {}
        run = inside.get("run") if isinstance(inside.get("run"), dict) else {}
        env = {}
        raw_env = (inside.get("environment") or {}).get("env") \
            if isinstance(inside.get("environment"), dict) else None
        for name, value in (list(raw_env.items())[:1024]
                            if isinstance(raw_env, dict) else []):
            if isinstance(value, str):
                env[name] = value
            elif isinstance(value, dict) and isinstance(
                    value.get("secret"), dict):
                env[name] = dict(value["secret"])
            elif isinstance(value, dict):
                env[name] = value.get("value", "")
        services = []
        raw_services = inside.get("services")
        for used in raw_services[:256] if isinstance(raw_services, list) else []:
            if not isinstance(used, dict):
                continue
            entry = {"service": used.get("service", "")}
            if "config" in used:
                cfg = used["config"]
                if isinstance(cfg, str) and cfg:
                    import json as _json
                    try:
                        cfg = _json.loads(cfg) if len(cfg) <= 1 << 20 else cfg
                    except (ValueError, RecursionError):
                        pass
                entry["config"] = cfg
            services.append(entry)
        called = w.get("called_off") if isinstance(
            w.get("called_off"), dict) else None
        ended = None
        if w.get("ended") == "signal" or "signal" in w and w.get("ended"):
            ended = {"signal": w.get("signal", "")}
        elif w.get("ended") == "code" or "code" in w and w.get("ended"):
            ended = {"code": _int(w.get("code"))}
        return cls(
            id=w["id"], kind=_word(shape.get("kind", "oci"), "kind"),
            phase=_word(w.get("phase", "stopped"), "phase"),
            wanted=_word(w.get("wanted", "stopped"), "phase"),
            cpus=_int(shape.get("cpus"), 1), memory=_int(shape.get("memory")),
            on=w.get("on", "") if isinstance(w.get("on", ""), str) else "",
            devices=_list(shape.get("devices"), 256),
            command=_strs(run.get("command"), 1024),
            args=_strs(run.get("args"), 1024),
            waiting=w.get("waiting") or None,
            moving=w.get("moving") or None,
            arriving_from=_dict(w.get("arriving")).get("from") or None,
            held_still_at_most=(_int(w["held_still_at_most"])
                                if "held_still_at_most" in w else None),
            called_off=({"doing": _word(called.get("doing", ""), "doing"),
                         "why": called.get("why", ""),
                         "at": _time(called.get("at"))} if called else None),
            env=env, services=services, ended=ended,
            raw=w, **_described(w))


@dataclass
class ExecResult:
    code: int
    output: bytes = b""
    errors: bytes = b""

    @property
    def text(self) -> str:
        return self.output.decode(errors="replace") \
            if isinstance(self.output, (bytes, bytearray)) else ""


@dataclass
class FsEntry:
    name: str
    path: str
    type: str = "file"
    size: int = 0
    mode: int = 0
    uid: int = 0
    gid: int = 0
    symlink: str | None = None
    modified: datetime | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @property
    def is_dir(self) -> bool:
        return self.type == "directory"

    @property
    def is_file(self) -> bool:
        return self.type == "file"

    @property
    def is_symlink(self) -> bool:
        return self.type == "symlink"

    @classmethod
    def from_wire(cls, w: dict) -> "FsEntry":
        def text(v: Any) -> str:
            return v.decode(errors="surrogateescape") if isinstance(v, (bytes, bytearray)) else str(v or "")
        modified = None
        ts = w.get("modified")
        if isinstance(ts, dict) and "seconds" in ts:
            modified = _time(ts)
        elif isinstance(ts, str):
            try:
                modified = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except ValueError:
                modified = None
        return cls(
            name=text(w.get("name")), path=text(w.get("path")),
            type=_word(w.get("type", "file"), "entry_type"),
            size=max(0, _int(w.get("size"))), mode=_int(w.get("mode")),
            uid=_int(w.get("uid")), gid=_int(w.get("gid")),
            symlink=text(w["symlink"]) if w.get("symlink") else None,
            modified=modified, raw=w)


def _time(value):
    """Wire timestamp (dict/str/number) -> aware datetime or None."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None \
            and value.utcoffset() is not None \
            else value.replace(tzinfo=timezone.utc)
    if isinstance(value, dict) and "seconds" in value:
        seconds = _int(value["seconds"], None)
        nanos = _int(value.get("nanos", 0), None)
        if seconds is None or nanos is None \
                or not 0 <= nanos <= 999_999_999:
            return None
        try:
            return datetime.fromtimestamp(seconds + nanos / 1e9,
                                          tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        if len(value) > 64:
            return None
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo is not None \
            and parsed.utcoffset() is not None \
            else parsed.replace(tzinfo=timezone.utc)
    return None


def _int(value, default=0):
    """Wire int, tolerant but never coercive: bool, float-with-
    fraction, and non-digit strings degrade to the default instead
    of int(True)==1 / int(1.9)==1 / int(" 12 ")==12 inventions.
    Proto JSON carries int64 as a digit string, so that stays."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) and value == int(value) and abs(value) < 2 ** 63 \
            else default
    if isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,19}", value):
        return int(value)
    return default


@dataclass
class PublicRange:
    name: str
    use: str = "ports"
    blocks: list = field(default_factory=list)
    only: list | None = None
    held: list = field(default_factory=list)
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        only = [{"from": _int(s.get("from")), "to": _int(s.get("to"))}
                for s in _list(w.get("only"), 256) if isinstance(s, dict)]
        return cls(name=w.get("name", ""), use=_word(w.get("use", "ports"), "range_use"),
                   blocks=_strs(w.get("blocks"), 1024), only=only or None,
                   held=[{"address": h.get("address", ""), "by": h.get("by", "")}
                         for h in _list(w.get("held"), 1024)
                         if isinstance(h, dict)], raw=w)


@dataclass
class PublicPort:
    id: str
    range: str = ""
    address: str = ""
    port: int = 0
    protocol: str = "tcp"
    to: dict | None = None
    from_: list | None = None
    made: datetime | None = None
    name: str | None = None
    labels: dict | None = None
    tags: list | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        to = w.get("to")
        return cls(id=w["id"], range=w.get("range", ""), address=w.get("address", ""),
                   port=_int(w.get("port")), protocol=_word(w.get("protocol", "tcp"), "protocol"),
                   to=({"machine": to.get("machine", ""), "net": to.get("net", ""),
                        "port": _int(to.get("port"))}
                       if isinstance(to, dict) else None),
                   from_=_strs(w.get("from"), 1024) or None,
                   made=_time(w.get("made")), raw=w, **_described(w))


@dataclass
class SshKey:
    id: str
    key: str = ""
    fingerprint: str = ""
    users: list | None = None
    made: datetime | None = None
    name: str | None = None
    labels: dict | None = None
    tags: list | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        return cls(id=w["id"], key=w.get("key", ""), fingerprint=w.get("fingerprint", ""),
                   users=_strs(w.get("users"), 256) or None,
                   made=_time(w.get("made")), raw=w, **_described(w))


@dataclass
class SshGateway:
    id: str
    range: str = ""
    address: str = ""
    port: int = 0
    held: str = ""
    to: str | None = None
    from_: list | None = None
    host_key: dict = field(default_factory=dict)
    keys: list = field(default_factory=list)
    made: datetime | None = None
    name: str | None = None
    labels: dict | None = None
    tags: list | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        hk = _dict(w.get("host_key"))
        return cls(id=w["id"], range=w.get("range", ""), address=w.get("address", ""),
                   port=_int(w.get("port")), held=w.get("held", ""),
                   to=w.get("to") or None,
                   from_=_strs(w.get("from"), 1024) or None,
                   host_key={"key": hk.get("key", ""), "fingerprint": hk.get("fingerprint", "")},
                   keys=[SshKey.from_wire(k)
                         for k in _list(w.get("keys"), 256)
                         if isinstance(k, dict)],
                   made=_time(w.get("made")), raw=w, **_described(w))


@dataclass
class Host:
    id: str
    hostname: str = ""
    mode: str = "http"
    to: dict | None = None
    certificate: str | None = None
    from_: list | None = None
    proxy_protocol: bool | None = None
    wakes: bool = False
    dns: dict = field(default_factory=dict)
    resolves: bool = False
    ready: bool = False
    made: datetime | None = None
    name: str | None = None
    labels: dict | None = None
    tags: list | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        to = w.get("to")
        if w.get("dns") == "cluster" or (isinstance(w.get("dns"), dict) and "cluster" in w["dns"]):
            zone = _dict(w.get("cluster")
                         or _dict(w.get("dns")).get("cluster")).get("zone", "")
            dns = {"by": "cluster", "zone": zone}
        else:
            owner = _dict(w.get("owner")
                          or _dict(w.get("dns")).get("owner"))
            dns = {"by": "owner",
                   "addresses": _strs(owner.get("addresses"), 256)}
        return cls(id=w["id"], hostname=w.get("hostname", ""),
                   mode=_word(w.get("mode", "http"), "mode"),
                   to=({"machine": to.get("machine", ""), "port": _int(to.get("port"))}
                       if isinstance(to, dict) else None),
                   certificate=w.get("certificate") or None,
                   from_=_strs(w.get("from"), 1024) or None,
                   proxy_protocol=(_bool(w["proxy_protocol"]) if "proxy_protocol" in w else None),
                   wakes=_bool(w.get("wakes")), dns=dns,
                   resolves=_bool(w.get("resolves")), ready=_bool(w.get("ready")),
                   made=_time(w.get("made")), raw=w, **_described(w))


@dataclass
class DnsRecord:
    name: str
    kind: str
    values: list = field(default_factory=list)
    ttl: int = 300
    by: str = "caller"
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        return cls(name=w.get("name", ""), kind=_word(w.get("kind", ""), "record_kind"),
                   values=_strs(w.get("values"), 256), ttl=_int(w.get("ttl"), 300),
                   by=_word(w.get("by", "caller"), "by"), raw=w)


@dataclass
class Zone:
    id: str
    domain: str = ""
    name_servers: list = field(default_factory=list)
    delegated: bool = False
    records: list = field(default_factory=list)
    name: str | None = None
    labels: dict | None = None
    tags: list | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        return cls(id=w["id"], domain=w.get("domain", ""),
                   name_servers=_strs(w.get("name_servers"), 256),
                   delegated=_bool(w.get("delegated")),
                   records=[DnsRecord.from_wire(r)
                            for r in _list(w.get("records"), 1024)
                            if isinstance(r, dict)],
                   raw=w, **_described(w))


@dataclass(frozen=True)
class SecretRef:
    store: str
    name: str

    @classmethod
    def from_wire(cls, w):
        if isinstance(w, cls):
            return w
        if isinstance(w, dict):
            return cls(store=w.get("store", ""), name=w.get("name", ""))
        if isinstance(w, (tuple, list)) and len(w) == 2:
            return cls(store=w[0], name=w[1])
        return cls(store="", name="")


@dataclass
class SecretStore:
    id: str
    secrets: list = field(default_factory=list)
    name: str | None = None
    labels: dict | None = None
    tags: list | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        return cls(id=w["id"], secrets=_strs(w.get("secrets"), 1024),
                   raw=w, **_described(w))


@dataclass
class Secret:
    """What the cluster says of one secret; never its value."""
    store: str
    name: str
    set: datetime | None = None
    used_by: list = field(default_factory=list)
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        return cls(store=w.get("store", ""), name=w.get("name", ""),
                   set=_time(w.get("set")),
                   used_by=_strs(w.get("used_by"), 256), raw=w)


@dataclass
class RegistryCredential:
    id: str
    registry: str = ""
    username: str = ""
    secret: SecretRef | None = None
    made: datetime | None = None
    name: str | None = None
    labels: dict | None = None
    tags: list | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        return cls(id=w["id"], registry=w.get("registry", ""),
                   username=w.get("username", ""),
                   secret=SecretRef.from_wire(w["secret"]) if w.get("secret") else None,
                   made=_time(w.get("made")), raw=w, **_described(w))


@dataclass
class Issuer:
    name: str
    kind: str = "ca"
    days: int | None = None
    directory: str | None = None
    email: str | None = None
    challenges: list = field(default_factory=list)
    default: bool = False
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w, default=False):
        if "ca" in w or w.get("kind") == "ca":
            ca = _dict(w.get("ca")) or w
            return cls(name=ca.get("name", ""), kind="ca",
                       days=_int(ca.get("days"), 90), default=default, raw=w)
        acme = _dict(w.get("acme")) or w
        challenges = _list(acme.get("challenges"), 64) or (
            [acme["challenge"]] if acme.get("challenge") else [])
        return cls(name=acme.get("name", ""), kind="acme",
                   directory=acme.get("directory"), email=acme.get("email") or None,
                   challenges=[_word(c, "challenge") for c in challenges],
                   default=default, raw=w)


@dataclass
class Certificate:
    id: str
    hostnames: list = field(default_factory=list)
    source: dict = field(default_factory=dict)
    state: str = "pending"
    why: str | None = None
    expires: datetime | None = None
    name: str | None = None
    labels: dict | None = None
    tags: list | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        if w.get("source") == "secrets" or "secrets" in w:
            s = _dict(w.get("secrets"))
            source = {"kind": "secrets",
                      "certificate": SecretRef.from_wire(s.get("certificate") or {}),
                      "key": SecretRef.from_wire(s.get("key") or {})}
        else:
            issuer = w.get("issuer") or {}
            source = {"kind": "issuer",
                      "issuer": issuer.get("issuer", "") if isinstance(issuer, dict) else issuer}
        return cls(id=w["id"], hostnames=_strs(w.get("hostnames"), 256),
                   source=source,
                   state=_word(w.get("state", "pending"), "state"),
                   why=w.get("why") or None, expires=_time(w.get("expires")),
                   raw=w, **_described(w))


@dataclass
class Node:
    kind: str
    name: str
    at: str = ""
    membership: str | None = None
    leading: bool | None = None
    health: str | None = None
    placement: str | None = None
    build: str | None = None
    applies: dict | None = None
    held: str | None = None
    architecture: str | None = None
    has: dict | None = None
    usage: dict = field(default_factory=dict)
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def control_from_wire(cls, w, leader=None):
        arch = _dict(w.get("has")).get("architecture")
        return cls(kind="control", name=w.get("name", ""), at=w.get("at", ""),
                   leading=(w.get("name") == leader),
                   build=w.get("build") or None,
                   applies=({"from": _int(_dict(w.get("applies")).get("from")),
                             "to": _int(_dict(w.get("applies")).get("to"))}
                            if isinstance(w.get("applies"), dict) else None),
                   architecture=_word(arch, "architecture") if arch else None, raw=w)

    @classmethod
    def member_from_wire(cls, w):
        learner = _dict(w.get("node"))
        kind = learner.get("kind") or ("worker" if "worker" in learner else "ingress")
        if kind not in ("worker", "ingress"):
            kind = "worker" if "worker" in learner else "ingress"
        inner = _dict(learner.get(kind))
        usage = {}
        for field_name in ("cpus", "memory_total", "memory_in_use", "memory_reclaimable",
                           "memory_given", "pool", "pool_free", "disk", "disk_used",
                           "disk_unpushed", "disk_cached", "memory_put_away", "put_away_room"):
            if field_name in w:
                usage[field_name] = _int(w[field_name])
        overcommit = _dict(w.get("overcommit"))
        if overcommit.get("most") == "disabled" and overcommit.get("disabled"):
            usage["overcommit"] = "disabled"
        elif overcommit.get("most") == "times":
            usage["overcommit"] = _int(overcommit.get("times"))
        if w.get("endpoint"):
            usage["endpoint"] = w["endpoint"]
        arch = _dict(w.get("has")).get("architecture")
        arch = _word(arch, "architecture") if arch else None
        has = None
        if arch and kind == "worker":
            has = {"architecture": arch}
            controllers = [_word(c, "interrupt_controller")
                           for c in _list(_dict(w.get("has")).get(
                               "interrupt_controllers"), 64)]
            if controllers:
                has["interrupt_controllers"] = controllers
        return cls(kind=kind, name=inner.get("name", ""), at=inner.get("at", ""),
                   membership=_word(w["membership"], "membership") if w.get("membership") else None,
                   health=_word(w["health"], "health") if w.get("health") else None,
                   placement=(_word(w["placement"], "placement")
                              if kind == "worker" and w.get("placement") else None),
                   build=w.get("build") or None,
                   applies=({"from": _int(_dict(w.get("applies")).get("from")),
                             "to": _int(_dict(w.get("applies")).get("to"))}
                            if isinstance(w.get("applies"), dict) else None),
                   held=w.get("held") or None,
                   architecture=arch if kind == "ingress" else None,
                   has=has, usage=usage, raw=w)


@dataclass
class ClusterVersion:
    build: str = ""
    differing: list = field(default_factory=list)
    rules: int = 1
    raise_: dict | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        raise_ = None
        if isinstance(w.get("raise"), dict):
            r = w["raise"]
            raise_ = {"to": _int(r.get("to")),
                      "waits_for": [{"node": x.get("node", ""),
                                     **({"applies": x["applies"]} if x.get("applies") else {})}
                                    for x in _list(r.get("waits_for"), 1024)
                                    if isinstance(x, dict)],
                      **({"due": _time(r["due"])} if r.get("due") else {})}
        return cls(build=w.get("build", ""),
                   differing=_strs(w.get("differing"), 1024),
                   rules=max(1, _int(w.get("rules"))), raise_=raise_, raw=w)


@dataclass
class Pool:
    volumes: list = field(default_factory=list)
    reserve: int = 0
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        volumes = [{"volume": v.get("volume", ""), "size": _int(v.get("size")),
                    "used": _int(v.get("used")), "handed": _int(v.get("handed")),
                    "by": [{"node": b.get("node", ""), "handed": _int(b.get("handed")),
                            "used": _int(b.get("used"))}
                           for b in _list(v.get("by"), 1024)
                           if isinstance(b, dict)]}
                   for v in _list(w.get("volumes"), 1024)
                   if isinstance(v, dict)]
        return cls(volumes=volumes, reserve=_int(w.get("reserve")), raw=w)


@dataclass
class Totals:
    workers: int = 0
    machines: int = 0
    cpus: int = 0
    memory: int = 0
    memory_used: int = 0
    pool: int = 0
    pool_used: int = 0
    by_architecture: list = field(default_factory=list)
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        by_arch = []
        for one in _list(w.get("by_architecture"), 64):
            if not isinstance(one, dict):
                continue
            arch = _word(one.get("architecture", ""), "architecture")
            if arch in ("x86-64", "arm64"):
                by_arch.append({"architecture": arch, "workers": _int(one.get("workers")),
                                "machines": _int(one.get("machines")),
                                "cpus": _int(one.get("cpus")), "memory": _int(one.get("memory")),
                                "memory_used": _int(one.get("memory_used"))})
        return cls(workers=_int(w.get("workers")), machines=_int(w.get("machines")),
                   cpus=_int(w.get("cpus")), memory=_int(w.get("memory")),
                   memory_used=_int(w.get("memory_used")), pool=_int(w.get("pool")),
                   pool_used=_int(w.get("pool_used")), by_architecture=by_arch, raw=w)


@dataclass
class ClusterEvent:
    at: int
    what: str
    time: datetime | None = None
    machine: str | None = None
    disk: str | None = None
    point: str | None = None
    of: str | None = None
    network: str | None = None
    node: str | None = None
    from_: str | None = None
    to: str | None = None
    health: str | None = None
    doing: str | None = None
    why: str | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        """None for event kinds the TS surface does not expose (changed,
        node_placement), mirroring eventOut."""
        kind = w.get("what", "")
        if not isinstance(kind, str):
            return None
        body = _dict(w.get(kind))
        out = cls(at=_int(w.get("at")), what=kind.replace("_", "-"),
                  time=_time(w.get("time")), raw=w)
        if kind in ("machine_created", "machine_removed"):
            out.machine = body.get("machine")
        elif kind == "machine_phase":
            out.machine = body.get("machine")
            out.from_ = _word(body.get("from", ""), "phase")
            out.to = _word(body.get("to", ""), "phase")
        elif kind == "machine_moved":
            out.machine, out.from_, out.to = body.get("machine"), body.get("from"), body.get("to")
        elif kind == "machine_called_off":
            out.machine = body.get("machine")
            out.doing = _word(body.get("doing", ""), "doing")
            out.why = body.get("why", "")
        elif kind in ("disk_created", "disk_ready", "disk_removed"):
            out.disk = body.get("disk")
        elif kind in ("point_captured", "point_ready", "point_removed"):
            out.point, out.of = body.get("point"), body.get("of")
        elif kind == "point_failed":
            out.point, out.of, out.why = body.get("point"), body.get("of"), body.get("why", "")
        elif kind in ("network_created", "network_removed"):
            out.network = body.get("network")
        elif kind in ("node_joined", "node_left", "leader_elected"):
            out.node = body.get("node")
        elif kind == "node_membership":
            out.node, out.to = body.get("node"), _word(body.get("to", ""), "to")
        elif kind == "node_health":
            out.node, out.health = body.get("node"), _word(body.get("to", ""), "to")
        else:
            return None
        return out


@dataclass
class Person:
    id: str
    email: str = ""
    name: str | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        w = _dict(w)
        return cls(id=w.get("id", ""), email=w.get("email", ""),
                   name=w.get("name") or None, raw=w)


@dataclass
class Session:
    # repr=False: a session token in a log line is a leaked credential.
    token: str = field(repr=False)
    person: Person
    until: datetime | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        return cls(token=w.get("token", ""), person=Person.from_wire(w.get("person")),
                   until=_time(w.get("until")), raw=w)


@dataclass
class ApiKey:
    id: str
    of: str = ""
    made: datetime | None = None
    expires: datetime | None = None
    used: datetime | None = None
    name: str | None = None
    labels: dict | None = None
    tags: list | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        return cls(id=w["id"], of=w.get("of", ""), made=_time(w.get("made")),
                   expires=_time(w.get("expires")), used=_time(w.get("used")),
                   raw=w, **_described(w))


@dataclass
class GuestService:
    name: str
    hooks: list = field(default_factory=list)
    image: str = ""
    command: list = field(default_factory=list)
    keeps: str | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        return cls(name=w.get("name", ""),
                   hooks=[_word(h, "hook")
                          for h in _list(w.get("hooks"), 64)],
                   image=w.get("image", ""),
                   command=_strs(w.get("command"), 1024),
                   keeps=w.get("keeps") or None, raw=w)


@dataclass
class HostService:
    name: str
    address: str = ""
    image: str = ""
    command: list | None = None
    args: list | None = None
    config: object = None
    env: dict | None = None
    env_from: list | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        import json as _json
        env = {}
        for name, value in list(_dict(w.get("variables")).items())[:1024]:
            if isinstance(value, dict) and value.get("secret"):
                env[name] = SecretRef.from_wire(value["secret"])
            elif isinstance(value, dict):
                env[name] = value.get("text", "")
            else:
                env[name] = value
        config = w.get("config")
        if isinstance(config, str) and config:
            try:
                config = _json.loads(config) \
                    if len(config) <= 1 << 20 else config
            except (ValueError, RecursionError):
                pass
        return cls(name=w.get("name", ""), address=w.get("at", ""),
                   image=w.get("image", ""),
                   command=_strs(w.get("command"), 1024) or None,
                   args=_strs(w.get("args"), 1024) or None,
                   config=config, env=env or None,
                   env_from=_strs(w.get("env_from"), 256) or None, raw=w)


@dataclass
class UsageReport:
    format: int = 0
    cluster: str = ""
    release: str = ""
    commit: str = ""
    sent: datetime | None = None
    license: dict = field(default_factory=dict)
    nodes: list = field(default_factory=list)
    controls: int = 0
    workers: int = 0
    ingress: int = 0
    worker_cpus: int = 0
    worker_memory: int = 0
    machines: int = 0
    machine_cpus: int = 0
    machine_memory: int = 0
    disks: int = 0
    networks: int = 0
    points: int = 0
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        lic = _dict(w.get("license"))
        state = lic.get("state", "none")
        if state in ("valid", "expiring_soon", "grace", "expired"):
            one = _dict(lic.get(state))
            license_ = {"state": state.replace("_", "-"), "id": one.get("id", ""),
                        "licensee": one.get("licensee", ""),
                        "features": [_word(f, "feature")
                                     for f in _list(one.get("features"), 256)]}
        else:
            license_ = {"state": "rejected" if state == "rejected" else "none"}
        nodes = []
        for n in _list(w.get("nodes"), 4096):
            if not isinstance(n, dict):
                continue
            node = {"kind": _word(n.get("kind", ""), "node_kind")}
            if "cpus" in n:
                node["cpus"] = _int(n["cpus"])
            if "memory" in n:
                node["memory"] = _int(n["memory"])
            nodes.append(node)
        return cls(format=_int(w.get("format")), cluster=w.get("cluster", ""),
                   release=w.get("release", ""), commit=w.get("commit", ""),
                   sent=_time(w.get("sent")), license=license_, nodes=nodes,
                   controls=_int(w.get("controls")), workers=_int(w.get("workers")),
                   ingress=_int(w.get("ingress")), worker_cpus=_int(w.get("worker_cpus")),
                   worker_memory=_int(w.get("worker_memory")),
                   machines=_int(w.get("machines")), machine_cpus=_int(w.get("machine_cpus")),
                   machine_memory=_int(w.get("machine_memory")), disks=_int(w.get("disks")),
                   networks=_int(w.get("networks")), points=_int(w.get("points")), raw=w)


@dataclass
class Reporting:
    sent: bool = False
    because: str = "no-cluster-id"
    last: datetime | None = None
    next: UsageReport | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        return cls(sent=w.get("sent") is True,
                   because=_word(w.get("because", ""), "because"),
                   last=_time(w.get("last")),
                   next=UsageReport.from_wire(w["next"]) if w.get("next") else None, raw=w)


@dataclass
class License:
    """What a license names; never the license text itself."""
    id: str = ""
    licensee: str = ""
    issued: datetime | None = None
    expires: datetime | None = None
    grace: int = 0
    terms: str | None = None      # noncommercial|small-company|evaluation|commercial
    cluster: str | None = None
    features: list = field(default_factory=list)
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        return cls(
            id=w.get("id", ""), licensee=w.get("licensee", ""),
            issued=_time(w.get("issued")), expires=_time(w.get("expires")),
            grace=_int(w.get("grace")),
            terms=_word(w["terms"], "terms") if w.get("terms") else None,
            cluster=w.get("cluster") or None,
            features=[_word(f, "feature")
                      for f in _list(w.get("features"), 256)],
            raw=w)


@dataclass
class LicenseSeen:
    """How the cluster stands with its license (TS LicenseSeen)."""
    state: str = "none"  # none|valid|expiring-soon|grace|expired|rejected
    cluster: str | None = None
    license: License | None = None
    why: str | None = None  # Rejection word when state == "rejected"
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        state = w.get("state")
        # dynamic-protobuf dicts carry the oneof member, not the
        # discriminator protobufjs adds; accept either shape.
        if state is None:
            for member in ("valid", "expiring_soon", "grace", "expired",
                           "rejected", "none"):
                if member in w:
                    state = member
                    break
        cluster = w.get("cluster") or None
        if state == "rejected":
            why = _dict(w.get("rejected")).get("why", "")
            return cls(state="rejected", cluster=cluster,
                       why=_word(why, "rejection") if why else None, raw=w)
        if state in ("valid", "expiring_soon", "grace", "expired"):
            held = _dict(w.get(state))
            return cls(state=state.replace("_", "-"), cluster=cluster,
                       license=License.from_wire(_dict(held.get("license"))),
                       raw=w)
        return cls(state="none", cluster=cluster, raw=w)


@dataclass
class MoveProgress:
    machine: str = ""
    from_: str = ""
    to: str = ""
    step: str = ""  # preparing|copying-memory|switching-over|done|failed
    round: int | None = None
    remaining: int | None = None
    held_still: int | None = None
    why: str | None = None
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def from_wire(cls, w):
        return cls(
            machine=w.get("machine", ""), from_=w.get("from", ""),
            to=w.get("to", ""), step=_word(w.get("step", ""), "step"),
            round=_int(w["round"]) if "round" in w else None,
            remaining=_int(w["remaining"]) if "remaining" in w else None,
            held_still=_int(w["held_still"]) if "held_still" in w else None,
            why=w.get("why") or None, raw=w)


@dataclass
class Arrival:
    """How a wait on a machine ended (TS Arrival): it arrived where it was
    asked to be, what was asked was called off (with why), or someone asked
    for something else meanwhile (overtaken). Carries the machine as it is
    then; ``arrival.machine`` always, ``arrival.arrived`` etc. as bools."""
    state: str  # "arrived" | "called_off" | "overtaken"
    machine: Machine
    doing: str | None = None
    why: str | None = None

    @property
    def arrived(self) -> bool:
        return self.state == "arrived"

    @property
    def called_off(self) -> bool:
        return self.state == "called_off"

    @property
    def overtaken(self) -> bool:
        return self.state == "overtaken"


def judged(now: Machine, *, phase: str | None = None,
           moved_to: str | None = None, moved_from: str | None = None,
           move_known: bool = False, asked: str | None = None,
           seen_switched: bool = False,
           seen_current: bool = False) -> Arrival | None:
    """TS judged()/moved(): has this wait ended, and how? ``move_known``
    distinguishes a move wait whose answer named no destination."""
    if move_known and moved_to is not None:
        return _judged_move(now, moved_from, moved_to,
                            seen_switched, seen_current)
    if asked is not None and now.called_off \
            and now.called_off.get("doing") == asked:
        return Arrival("called_off", now, doing=asked,
                       why=now.called_off.get("why", ""))
    if move_known:
        if now.wanted not in ("running", "paused"):
            return Arrival("overtaken", now)
        if now.moving is None and now.arriving_from is None \
                and now.phase in ("running", "paused"):
            return Arrival("arrived", now)
        return None
    if phase is not None:
        if now.wanted != phase:
            return Arrival("overtaken", now)
        return Arrival("arrived", now) if now.phase == phase else None
    return None


def _judged_move(now, from_, to, switched, current):
    if (now.on == to and now.arriving_from is None) \
            or now.arriving_from == to:
        return Arrival("arrived", now)
    if now.called_off and now.called_off.get("doing") == "move" \
            and now.on != to and current:
        return Arrival("called_off", now, doing="move",
                       why=now.called_off.get("why", ""))
    if now.wanted not in ("running", "paused"):
        return Arrival("overtaken", now)
    if now.on == from_:
        if switched:
            return Arrival(
                "called_off", now, doing="move",
                why=f"the move was undone: the machine is on {from_} again")
        return None
    return Arrival("overtaken", now) if now.on != to else None
