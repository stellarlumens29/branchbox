"""Branchbox: forkable AI sandboxes on virtax points.

Capture a point of a running sandbox, fork it into N branches that carry on
from the same memory+disk instant, run a different attempt in each (with
per-branch egress presets), diff their filesystems, meter locally, keep the
winner, discard or roll back the rest. Rollback = start again from the same
point. Branches can carry a TTL; ``reap_expired()`` discards the expired ones.

Metering here is local bookkeeping (wall time, exec count, bytes through
exec), labelled as such -- it is not cluster billing / usageReports.

Sync ``Branchbox`` wraps ``virtax.Client``; ``AsyncBranchbox`` wraps
``virtax.AsyncClient`` and fans ``run_all`` out concurrently with
``asyncio.gather`` (order preserved).
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import posixpath
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

from virtax import GiB
from virtax.models import ExecResult, Machine, Point

Clock = Callable[[], float]

EGRESS_PRESETS = ("off", "allowlist", "open")
MARKER_PATH = "/var/tmp/.branchbox-checkpoint-marker"


def _is_cut_short(error) -> bool:
    """True only for the transient stream-truncation class
    (virtax unavailable/cut-short, "file stream ended early",
    measured live 28-29 Dec 2026 on fork marker read_stream).
    Hash mismatch / permission / missing are NOT cut-short and
    must never be retried into a pass."""
    if getattr(error, "code", None) == "cut-short":
        return True
    text = str(error or "").lower()
    return "cut-short" in text or "file stream ended early" in text


def _parse_sha256sum(text) -> str | None:
    """Digest from `sha256sum <path>` output, or None. Strict:
    first field exactly 64 lowercase hex; anything else (error
    text, uppercase, truncated) is not a digest."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode(errors="replace")
    if not isinstance(text, str):
        return None
    fields = text.strip().split()
    if not fields:
        return None
    digest = fields[0]
    if len(digest) == 64 and all(
            c in "0123456789abcdef" for c in digest):
        return digest
    return None


class BranchExpired(TimeoutError):
    """Raised when running in a branch whose TTL has elapsed."""


def _canonical_word(value, prefix, allowed):
    if not isinstance(value,str): raise ValueError(f"bad {prefix}: {value!r}")
    v=value.strip().lower().replace('-','_')
    if v.startswith(prefix+'_'): v=v[len(prefix)+1:]
    if v not in allowed: raise ValueError(f"bad {prefix}: {value!r}")
    return v

def _port_int(value):
    if isinstance(value,bool) or not isinstance(value,int):
        raise ValueError(f"bad port: {value!r} (want int)")
    return value

def _canonical_ports(ports):
    if ports is None: return [{"from":1,"to":65535}]
    if isinstance(ports,int) and not isinstance(ports,bool): ports=[ports]
    if isinstance(ports,(str,bytes,dict)) or not hasattr(ports,'__iter__'):
        raise ValueError(f"bad ports: {ports!r}")
    out=[]
    for port in ports:
        # Bounded like the wire layer (1024): an unbounded ports
        # iterable must not hang/OOM canonicalisation, and a rule
        # the wire would refuse must fail here, before any network
        # or machine is created.
        if len(out) >= 1024:
            raise ValueError("too many egress port ranges (max 1024)")
        if isinstance(port,dict):
            if set(port)-{'from','to'} or not port: raise ValueError(f"bad port range: {port!r}")
            lo=_port_int(port.get('from',port.get('to'))); hi=_port_int(port.get('to',port.get('from')))
        elif isinstance(port,(tuple,list)):
            if len(port)!=2: raise ValueError(f"bad port range: {port!r}")
            lo,hi=_port_int(port[0]),_port_int(port[1])
        else: lo=hi=_port_int(port)
        if not (1<=lo<=hi<=65535): raise ValueError(f"bad port range: {port!r}")
        out.append(lo if lo==hi else {"from":lo,"to":hi})
    if not out: raise ValueError("egress rule needs at least one port")
    return out

def _parse_cidr(value, what):
    """Strict CIDR parse, mirroring virtax.convert._cidr: a string
    only, no surrounding whitespace, no IPv6 scope id (``%eth0`` --
    ipaddress keeps it in the canonical string and the wire layer
    then refuses it, but only after a network was created). The
    range validated here is exactly the range sent on the wire."""
    if not isinstance(value, str) or not value \
            or value != value.strip() or "%" in value:
        raise ValueError(f"{what} is not a CIDR range: {value!r}")
    try:
        return ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError(f"{what} is not a CIDR range: {value!r}") from exc

def _bounded_list(iterable, cap, what):
    """Materialise at most cap+1 items: caps must bite during
    iteration, not after an unbounded generator is exhausted."""
    out = []
    for item in iterable:
        out.append(item)
        if len(out) > cap:
            raise ValueError(f"too many {what} (max {cap})")
    return out

def _port_intervals(ports):
    return [(p,p) if isinstance(p,int) else (p['from'],p['to']) for p in ports]

# IPv6 spaces that embed the whole IPv4 space: v4-mapped and the
# well-known NAT64 prefix. An allow covering either is open v4 egress
# in IPv6 clothing on stacks that translate them.
_EMBEDDED_V4 = (ipaddress.ip_network("::ffff:0:0/96"),
                ipaddress.ip_network("64:ff9b::/96"),
                ipaddress.ip_network("64:ff9b:1::/48"))
# Narrowest prefix that still names at most 256 embedded IPv4
# addresses, per space (embedded address width differs: /96 spaces
# embed at bit 96, the local-use NAT64 /48 embeds at bit 48).
_EMBEDDED_MIN_PREFIX = {96: 121, 48: 73}

def _reject_split_catchall(rules):
    # Reject allow unions that cover every address of a family, however
    # the pieces are sliced across ports/protocols: 0.0.0.0/1 on low
    # ports + 128.0.0.0/1 on high ports (or tcp/udp) still reaches
    # every address somewhere, so it is open egress in a costume.
    allows=[ipaddress.ip_network(r['to']) for r in rules if r['action']=='allow']
    for family in (4,6):
        fam=[n for n in allows if n.version==family]
        if fam and any(n.prefixlen==0 for n in ipaddress.collapse_addresses(fam)):
            raise ValueError("egress allow rules together cover every address; use egress='open' if you really mean everything out")
    for space in _EMBEDDED_V4:
        pieces=[n for n in allows if n.version==6 and n.subnet_of(space)]
        if pieces and any(n==space for n in ipaddress.collapse_addresses(pieces)):
            raise ValueError("egress allow rules together cover IPv4-embedded space; name the IPv4 range directly")

def _reject_mapped_v4(network, action):
    if action=='allow' and network.version==6 and any(
            network.prefixlen < _EMBEDDED_MIN_PREFIX[space.prefixlen]
            and network.overlaps(space) for space in _EMBEDDED_V4):
        raise ValueError("egress allow rule covers IPv4-embedded space (::ffff:0:0/96, 64:ff9b::/96 or 64:ff9b:1::/48); name the IPv4 range directly")

def _reject_unclosed_allow(rules):
    # virtax egress is documented default-allow ("traffic no rule
    # matches leaves"), measured on a real cluster: allow rules alone
    # do NOT close the rest -- a footgun, not an upstream bug. A raw
    # list carrying allow rules but no full deny catch-all
    # (both families, all ports, both protocols, after the last allow)
    # is open egress wearing an allowlist costume -- same fail-open the
    # empty-list and allowlist-preset guards already refuse. Deny-only
    # lists stay legal (explicit open-minus-one-range).
    if not any(r['action']=='allow' for r in rules): return
    last_allow=max(i for i,r in enumerate(rules) if r['action']=='allow')
    for family,to in ((4,'0.0.0.0/0'),(6,'::/0')):
        # Closed when the deny catch-alls after the last allow cover
        # every port for both protocols, however they are sliced:
        # one protocol-less rule, split port intervals whose union
        # is 1-65535, or a tcp+udp pair each covering all ports.
        # (The wire layer virtax.convert.egress_in already accepts
        # split ports; Branchbox refusing them was an inconsistency
        # that rejected a genuinely closed rule set.)
        def _covers(intervals):
            covered_to=0
            for lo,hi in sorted(intervals):
                if lo>covered_to+1: return False
                covered_to=max(covered_to,hi)
            return covered_to>=65535
        tail=[r for r in rules[last_allow+1:]
              if r['action']=='deny' and r['to']==to]
        closed=_covers([iv for r in tail if 'protocol' not in r
                        for iv in _port_intervals(r['ports'])]) or all(
            _covers([iv for r in tail if r.get('protocol')==proto
                     for iv in _port_intervals(r['ports'])])
            for proto in ('tcp','udp'))
        if not closed:
            raise ValueError(
                "raw egress allow rules do not close egress by themselves; "
                f"append a deny catch-all for {to} (all ports) after the "
                "allow rules, or use egress='allowlist' with allow=[...]")

def _canonical_rule(rule, *, allow_only=False):
    if not isinstance(rule,dict): raise ValueError(f"bad egress rule: {rule!r}")
    if set(rule)-{'action','to','ports','protocol'}: raise ValueError(f"unknown egress rule keys: {sorted(set(rule)-{'action','to','ports','protocol'})}")
    if 'action' not in rule: raise ValueError("egress rule needs an explicit action (allow or deny)")
    if 'ports' in rule and rule['ports'] is None: raise ValueError("egress rule ports must not be None")
    action=_canonical_word(rule['action'],'action',('allow','deny'))
    if allow_only and action!='allow': raise ValueError("allowlist preset only takes allow rules")
    network=_parse_cidr(rule.get('to'), "egress rule")
    _reject_mapped_v4(network, action)
    protocol=rule.get('protocol')
    if protocol is not None: protocol=_canonical_word(protocol,'protocol',('tcp','udp'))
    out={'action':action,'to':str(network),'ports':_canonical_ports(rule.get('ports'))}
    if protocol: out['protocol']=protocol
    return out


def _validate_allow_entry(entry) -> dict:
    """One allowlist entry -> egress rule dict for virtax.convert.egress_in.

    Accepts "203.0.113.0/24", ("203.0.113.0/24", [443, (8000, 8100)]),
    or {"to": cidr, "ports": [...], "protocol": "tcp"}.
    Default ports [443] + protocol tcp (https out, nothing else;
    protocol-less virtax rules mean TCP+UDP, so UDP/443 must be
    opted into explicitly with protocol='udp').
    """
    if isinstance(entry, str):
        to, ports, protocol = entry, [443], "tcp"
    elif isinstance(entry, (tuple, list)) and len(entry) == 2:
        to, ports, protocol = entry[0], entry[1], "tcp"
    elif isinstance(entry, dict):
        if set(entry)-{'action','to','ports','protocol'}: raise ValueError(f"unknown allowlist entry keys: {sorted(set(entry)-{'action','to','ports','protocol'})}")
        to = entry.get("to")
        ports = entry.get("ports", [443])
        if ports is None: raise ValueError("allowlist entry ports must not be None")
        protocol = entry.get("protocol", "tcp")
        _canonical_word(entry.get("action", "allow"), "action", ("allow",))
    else:
        raise ValueError(f"bad allowlist entry: {entry!r}")
    network = _parse_cidr(to, "allowlist entry")
    if network.prefixlen == 0:
        # 0.0.0.0/0 or ::/0 in an "allowlist" is open egress wearing a
        # costume -- exactly the bypass a poisoned agent needs. Refuse
        # it here; callers who truly want everything out must say
        # egress="open" out loud.
        raise ValueError(
            f"allowlist entry {to!r} covers every address; an allowlist "
            "must name specific ranges (use egress='open' if you really "
            "mean everything out)")
    _reject_mapped_v4(network, 'allow')
    # Host bits already rejected by _parse_cidr (strict): the wire
    # rule is exactly the range that was named, never widened.
    to = str(network)
    wire_ports = _canonical_ports(ports)
    if protocol is not None:
        protocol = _canonical_word(protocol, "protocol", ("tcp", "udp"))
    rule = {"action": "allow", "to": str(to), "ports": wire_ports}
    if protocol:
        rule["protocol"] = protocol
    return rule


def normalize_egress(egress="off", allow: Iterable | None = None):
    """(label, value) for a per-branch egress preset.

    "off" -> False (nothing out), "open" -> True (everything out),
    "allowlist" -> allow rules only (requires ``allow=`` CIDR entries).
    Raw bool / raw rule list pass through for backwards compatibility.
    ``allow=`` with any other preset is refused, never silently
    ignored: ``egress="open", allow=[...]`` must not read as a
    restriction while opening everything, and ``egress="off"`` with
    an allow list must not read as an allowlist.
    """
    if allow is not None and egress != "allowlist":
        raise ValueError(
            "allow= only applies to egress='allowlist'; refusing to "
            f"silently ignore it next to egress={egress!r}")
    if isinstance(egress, bool):
        return ("open" if egress else "off"), egress
    if isinstance(egress, (list, tuple)):
        if not egress:
            raise ValueError("empty egress rule list is ambiguous (allow rules alone do not close egress); use egress='off' for nothing out")
        if len(egress) > 1024: raise ValueError("too many egress rules (max 1024)")
        rules = [_canonical_rule(rule) for rule in egress]
        _reject_split_catchall(rules)
        _reject_unclosed_allow(rules)
        return "custom", rules
    if egress == "off":
        return "off", False
    if egress == "open":
        return "open", True
    if egress == "allowlist":
        if isinstance(allow, (str, bytes)):
            raise ValueError("allow= takes a list of CIDR entries, not one string")
        entries = _bounded_list(allow or [], 1024, "allowlist entries")
        if not entries:
            raise ValueError("egress='allowlist' needs allow=[cidr, ...]")
        # Measured on a real virtax cluster (boxd nested VM, 24 Dec
        # 2026): allow rules alone do NOT close the rest -- virtax
        # egress is documented default-allow, so the allowlist branch
        # reached non-allowlisted hosts too. The
        # preset must end with explicit deny catch-alls so only the
        # named ranges/ports leave the branch.
        rules = [_validate_allow_entry(e) for e in entries]
        _reject_split_catchall(rules)
        rules.append({"action": "deny", "to": "0.0.0.0/0",
                      "ports": [{"from": 1, "to": 65535}]})
        rules.append({"action": "deny", "to": "::/0",
                      "ports": [{"from": 1, "to": 65535}]})
        return "allowlist", rules
    raise ValueError(f"unknown egress preset {egress!r}; "
                     f"use one of {EGRESS_PRESETS}, a bool, or raw rules")


@dataclass
class Branch:
    name: str
    machine: Machine
    point: Point
    egress: str = "off"
    created_at: float = 0.0
    expires_at: float | None = None
    execs: int = 0
    input_bytes: int = 0
    output_bytes: int = 0
    wall_seconds: float = 0.0
    last: ExecResult | None = None
    verified: bool = False
    marker_sha256: str | None = None
    parent: str | None = None    # branch this was forked from, if nested
    state: str = "running"       # running | hibernated (scale-to-zero)
    last_activity: float = 0.0
    timeline: list = field(default_factory=list)  # transactional steps
    network_name: str | None = None
    network_id: str | None = None
    own_network: bool = False    # per-branch network: discard removes it
    egress_value: object = None  # wire value behind the egress label

    def expired(self, now: float) -> bool:
        # Crafted expires_at/now degrade to not-expired, never crash
        # reap_expired for every other branch.
        return isinstance(self.expires_at, (int, float)) \
            and not isinstance(self.expires_at, bool) \
            and isinstance(now, (int, float)) \
            and not isinstance(now, bool) \
            and now >= self.expires_at

    def ttl_left(self, now: float) -> float | None:
        if not isinstance(self.expires_at, (int, float)) \
                or isinstance(self.expires_at, bool) \
                or not isinstance(now, (int, float)) \
                or isinstance(now, bool) \
                or abs(self.expires_at) > 253402300799 \
                or abs(now) > 253402300799:
            return None
        return max(0.0, float(self.expires_at) - float(now))


@dataclass(frozen=True)
class FileFingerprint:
    path: str
    type: str = "file"
    size: int = 0
    sha256: str | None = None
    truncated: bool = False      # too large to hash; size-only comparison
    mode: int = 0                # permission/type bits; 0 = not reported


@dataclass
class FsDiff:
    """Filesystem difference between two branches under one root."""
    root: str
    left: str
    right: str
    added: list[str] = field(default_factory=list)      # only in right
    removed: list[str] = field(default_factory=list)    # only in left
    changed: list[str] = field(default_factory=list)    # in both, differ
    unknown: list[str] = field(default_factory=list)    # unhashable, same size
    unchanged: int = 0

    @property
    def identical(self) -> bool:
        # Unknown (unhashable, same size) is not identical: the content
        # was never compared, so claiming identity would overstate it.
        return not (self.added or self.removed or self.changed or self.unknown)

    def to_dict(self) -> dict:
        return {"root": self.root, "left": self.left, "right": self.right,
                "added": self.added, "removed": self.removed,
                "changed": self.changed, "unknown": self.unknown,
                "unchanged": self.unchanged, "identical": self.identical}

    def summary(self) -> str:
        return (f"diff {self.left} -> {self.right} under {self.root}: "
                f"+{len(self.added)} -{len(self.removed)} "
                f"~{len(self.changed)} ={self.unchanged} "
                f"?{len(self.unknown)}")


def compute_diff(left_name: str, left: dict[str, FileFingerprint],
                 right_name: str, right: dict[str, FileFingerprint],
                 root: str) -> FsDiff:
    diff = FsDiff(root=root, left=left_name, right=right_name)
    for path in sorted(set(left) | set(right)):
        a, b = left.get(path), right.get(path)
        if a is None:
            diff.added.append(path)
        elif b is None:
            diff.removed.append(path)
        elif a.type != b.type or a.size != b.size or (
                a.mode and b.mode and a.mode != b.mode) or (
                a.sha256 and b.sha256 and a.sha256 != b.sha256):
            diff.changed.append(path)
        elif a.truncated or b.truncated:
            diff.unknown.append(path)
        else:
            diff.unchanged += 1
    return diff



@dataclass(frozen=True)
class Review:
    """A human-reviewable snapshot of one branch against a reference.

    ``digest`` binds the exact filesystem fingerprints of both branches
    at review time. ``keep_approved`` recomputes it before keeping, so
    any change after the human read the diff -- including a same-path
    content swap the path-level diff alone would not show -- invalidates
    the approval instead of riding on it.
    """
    left: str
    right: str
    root: str
    diff: dict
    digest: str
    snapshot_kw: tuple = ()      # bounds the review was taken with


def _review_digest(left_name, right_name, root, left_snap, right_snap) -> str:
    def rows(snap):
        return sorted(
            [path, fp.type, fp.size, fp.sha256, fp.truncated, fp.mode]
            for path, fp in snap.items())
    payload = json.dumps(
        {"left": left_name, "right": right_name, "root": root,
         "left_files": rows(left_snap), "right_files": rows(right_snap)},
        sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def _assert_reviewable(left_snap, right_snap) -> None:
    """A review digest is only a gate if every entry's content was
    actually hashed. A truncated (size-only) or special file can be
    swapped same-size after review and the digest would not move, so
    review/keep_approved refuse instead of approving the unknown."""
    unknown = sorted(
        path for snap in (left_snap, right_snap)
        for path, fp in snap.items()
        if fp.truncated or (fp.type != "directory" and fp.sha256 is None))
    if unknown:
        shown = ", ".join(unknown[:5])
        raise ValueError(
            f"review cannot bind unhashed entries ({shown}"
            f"{', ...' if len(unknown) > 5 else ''}); raise "
            "max_hash_bytes/max_total_bytes so every file is hashed, "
            "or remove special files from the reviewed root")


def _check_approval(winner, review, approved_by) -> None:
    if not isinstance(approved_by, str) or not approved_by.strip() \
            or len(approved_by) > 128 \
            or any(ord(c) < 32 or ord(c) == 127 for c in approved_by):
        raise ValueError("keep_approved needs a named human approver "
                         "(approved_by=...); anonymous approval is not "
                         "a gate")
    if not isinstance(review, Review) \
            or not isinstance(review.left, str) \
            or not isinstance(review.right, str) \
            or not isinstance(review.root, str) \
            or not isinstance(review.digest, str) \
            or len(review.digest) != 64 \
            or any(c not in "0123456789abcdef" for c in review.digest):
        raise ValueError("review is not a well-formed Review digest")
    if review.left == review.right:
        raise ValueError(
            "review reference and candidate are the same branch; "
            "a self-review binds nothing")
    if review.right != winner.name:
        raise ValueError(
            f"review covers branch {review.right!r}, not "
            f"{winner.name!r}; refusing to keep an unreviewed branch")

def _entry_mode(entry) -> int:
    mode=getattr(entry,'mode',0)
    return mode if isinstance(mode,int) and not isinstance(mode,bool) else 0

def _entry_signature(entry):
    """Identity of a listed entry for TOCTOU re-stat: a same-size
    swap (file->symlink, mode flip, retarget) between list and hash
    must not produce a fingerprint of two different objects."""
    modified = getattr(entry, "modified", None)
    return (getattr(entry, "type", None), getattr(entry, "size", None),
            _entry_mode(entry), getattr(entry, "symlink", None),
            None if modified is None else str(modified))


def _check_entry_unchanged(path, listed, now) -> None:
    if _entry_signature(listed) != _entry_signature(now):
        raise ValueError(
            f"snapshot entry changed while reading: {path} "
            "(TOCTOU swap refused; snapshot again)")


def _entry_path(root: str, entry) -> str:
    path = getattr(entry, "path", None) or getattr(entry, "name", None)
    if not isinstance(path,str) or not path or len(path) > 4096 or "\x00" in path: raise ValueError(f"bad snapshot entry path: {path!r}")
    if not path.startswith("/"):
        path = root.rstrip("/") + "/" + path
    # Normalise before the root-prefix check: /w/../etc/passwd must not
    # pass as "under /w" and get read by the host-side snapshot.
    return posixpath.normpath(path)


_SNAPSHOT_KW = ("max_files", "max_dirs", "max_depth",
                "max_total_bytes", "max_file_bytes", "max_hash_bytes")

def _validate_snapshot_args(root, bounds):
    """Validate snapshot root/bounds WITHOUT touching the branch:
    snapshot() used to wake a hibernated candidate first and only
    then refuse bad bounds, resuming exactly the agent the review
    gate had frozen."""
    for _v in bounds:
        if isinstance(_v, bool) or not isinstance(_v, int) or _v < 0:
            raise ValueError("snapshot bounds must be ints >= 0")
    if not isinstance(root, str) or "\x00" in root:
        raise ValueError(f"bad snapshot root: {root!r}")
    root = posixpath.normpath(root)
    if not root.startswith('/'):
        raise ValueError(f"snapshot root must be absolute: {root!r}")
    return root

def _validate_snapshot_kw(snapshot_kw):
    unknown = set(snapshot_kw) - set(_SNAPSHOT_KW)
    if unknown:
        raise ValueError(
            f"unknown snapshot options: {sorted(unknown)}")
    _validate_snapshot_args(
        "/workspace",
        tuple(snapshot_kw.get(k, 0) for k in _SNAPSHOT_KW))

def _validate_ttl(ttl):
    if ttl is not None and (isinstance(ttl,bool) or not isinstance(ttl,(int,float))
            or ttl!=ttl or ttl in (float('inf'),float('-inf')) or ttl<0
            or ttl > 30 * 86400):
        # A TTL past 30 days is "never" wearing a number (and
        # now+ttl overflowed to inf, which never expires).
        raise ValueError("ttl must be a finite number in 0..2592000 (30d)")
    return ttl


def _finite_now(value, what="now"):
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or value != value or value in (float("inf"), float("-inf")) \
            or abs(value) > 253402300799:
        # abs cap: float(10**400) OverflowErrors, and now+ttl near
        # float max overflows to inf = a branch that never expires.
        raise ValueError(f"{what} must be a finite number")
    return float(value)


def _strict_bool(value, what):
    if not isinstance(value, bool):
        raise ValueError(f"{what} must be True or False, not {value!r}")
    return value


def _validate_name(value, what, max_len=64):
    if not isinstance(value, str) or not value or len(value) > max_len \
            or not all(c.isascii() and (c.isalnum() or c in "-_")
                       for c in value) or not value[0].isalnum():
        raise ValueError(f"bad {what}: {value!r}")
    return value

def _validate_input(data):
    if data is not None and not isinstance(
            data,(str,bytes,bytearray,memoryview)):
        raise ValueError("exec input must be str or bytes")
    if data is not None and len(data) > 64 * 1024 * 1024:
        raise ValueError("exec input over 64MiB")
    return data

def _validate_command(command, *, allow_none=False):
    if command is None and allow_none: return None
    if isinstance(command,(str,bytes)) or not isinstance(command,(list,tuple)) \
            or not command or len(command) > 1024 \
            or not all(isinstance(c,str) and c and len(c) <= 131072
                       and "\x00" not in c for c in command):
        raise ValueError("command must be a non-empty list of strings, e.g. ['python3','-V']")
    return list(command)


_EXEC_KW = ("input", "cwd", "env", "user", "timeout", "keep", "as_",
            "terminal", "max_output_bytes")


def _validate_exec_kw(exec_kw):
    """Refuse unknown exec options BEFORE waking/checkpointing: a
    typo'd kwarg used to surface as TypeError only after the branch
    was woken (or a transactional checkpoint taken + rolled back)."""
    unknown = set(exec_kw) - set(_EXEC_KW)
    if unknown:
        raise ValueError(f"unknown exec options: {sorted(unknown)}")
    _validate_input(exec_kw.get("input"))
    return exec_kw

def _validate_fork(count, ttl, prefix):
    if isinstance(count,bool) or not isinstance(count,int) or not 1<=count<=256:
        raise ValueError("fork count must be an int in 1..256")
    _validate_ttl(ttl)
    _validate_name(prefix, "branch prefix")

CREATE_TIMEOUT = 300.0  # cold image boot in nested VM outlived 120s

def _validate_create_timeout(value):
    if isinstance(value,bool) or not isinstance(value,(int,float)) \
            or value != value or value in (float("inf"),float("-inf")) \
            or value <= 0 or value > 3600:
        raise ValueError("create_timeout must be a finite number in (0, 3600]")
    return float(value)

def _validate_env(env):
    """Sandbox environment: {NAME: value} or secret refs.

    Plain values are strings (bounded, no NUL); a secret value is
    {"store": <ref>, "name": <str>} exactly as the wire converter
    accepts. Anything else fails here, before a network/machine
    is created, instead of deep in create_machine_request."""
    if env is None:
        return None
    if not isinstance(env, dict) or len(env) > 128:
        raise ValueError("env must be a dict of at most 128 entries")
    out = {}
    for key, value in env.items():
        if not isinstance(key, str) or not key or len(key) > 128 \
                or not (key[0].isascii() and (key[0].isalpha() or key[0] == "_")) \
                or not all(c.isascii() and (c.isalnum() or c == "_") for c in key):
            raise ValueError(f"bad env name: {key!r}")
        if isinstance(value, str):
            if len(value) > 32768 or "\0" in value:
                raise ValueError(f"bad env value for {key}")
            out[key] = value
        elif isinstance(value, dict) and set(value) == {"store", "name"} \
                and isinstance(value["name"], str) and value["name"] \
                and len(value["name"]) <= 256 \
                and not any(ord(c) < 32 or ord(c) == 127
                            for c in value["name"]) \
                and (isinstance(value["store"], str)
                     and value["store"] and len(value["store"]) <= 256
                     and not any(c.isspace() or ord(c) < 32
                                 for c in value["store"])
                     or isinstance(getattr(value["store"], "id", None),
                                   str)
                     and bool(value["store"].id)):
            out[key] = {"store": value["store"], "name": value["name"]}
        else:
            raise ValueError(
                f"env[{key!r}] must be a string or "
                "{'store': ref, 'name': str} secret reference")
    return out

def _validate_sandbox(image_ref, cpus, memory, command, args, env=None):
    # str OCI ref, or a ready Image (pre-pulled: sandbox-create then
    # cannot die inside the pull, and no second disk is made).
    if isinstance(image_ref, str):
        if not image_ref or len(image_ref) > 1024 \
                or any(c.isspace() or ord(c) < 32 or ord(c) == 127
                       for c in image_ref):
            raise ValueError(f"bad image_ref: {image_ref!r}")
    elif not hasattr(image_ref, "disk"):
        raise ValueError("image_ref must be a non-empty string or Image")
    if isinstance(cpus,bool) or not isinstance(cpus,int) or not 1<=cpus<=256:
        raise ValueError("cpus must be an int in 1..256")
    if isinstance(memory,bool) or not isinstance(memory,int) or not 1<=memory<=1024**4:
        raise ValueError("memory must be an int byte count in 1..1TiB")
    _validate_command(command, allow_none=True)
    if args is not None and (isinstance(args,(str,bytes))
            or not isinstance(args,(list,tuple)) or len(args) > 1024
            or not all(isinstance(a,str) and len(a) <= 131072
                       and "\x00" not in a for a in args)):
        raise ValueError("args must be a list of strings")
    return _validate_env(env)

@dataclass
class Transaction:
    """One transactional shell step: checkpoint -> run -> commit|rewind.
    On non-zero exit / exception the branch is replaced by a fresh fork
    of the pre-step point (state rewound); on success the point stays
    on the timeline as a rewind target. ``branch`` is the live branch
    after the step (a new object when rewound)."""
    branch: "Branch"
    result: object | None
    point: object
    committed: bool
    rolled_back: bool
    label: str = ""
    def to_dict(self):
        return {"branch": self.branch.name, "machine": self.branch.machine.id,
                "point": self.point.id, "committed": self.committed,
                "rolled_back": self.rolled_back, "label": self.label,
                "code": None if self.result is None else self.result.code}

def _safe_step(step) -> dict:
    """Timeline step as a JSON-safe dict for attestation hashing.
    Normal steps pass through byte-identical (chain compatibility);
    malformed steps (bytes, circular, NaN, non-dict) become a stable
    placeholder so a corrupt branch cannot crash attestation/dashboard
    or produce a non-serialisable bundle."""
    if not isinstance(step,dict):
        return {"invalid_step":type(step).__name__}
    try:
        if len(step) > 64:
            return {"invalid_step": "too-many-keys"}
        encoded = json.dumps(step,sort_keys=True,allow_nan=False)
        if len(encoded) > 65536:
            return {"invalid_step": "oversized"}
        return dict(step)
    except (TypeError,ValueError,RecursionError):
        return {"invalid_step":"unserialisable",
                "keys":sorted(str(k)[:64] for k in step)[:32]}

class _Base:
    """Shared bookkeeping for sync and async Branchbox."""

    clock: Clock
    branches: dict[str, Branch]
    default_ttl: float | None

    @property
    def _reg_lock(self):
        # Guards branches/reserved/discarding short critical
        # sections only (never held across a client call, so no
        # deadlock with slow RPCs). Eager field on both boxes;
        # this fallback covers __new__-built test doubles.
        lock = getattr(self, "_registry_lock", None)
        if lock is None:
            lock = threading.RLock()
            self._registry_lock = lock
        return lock
    @property
    def _reserved(self):
        if not hasattr(self, "_reserved_names"):
            self._reserved_names = set()
        return self._reserved_names
    @property
    def _discarding(self):
        if not hasattr(self, "_discarding_set"): self._discarding_set=set()
        return self._discarding_set
    @property
    def _sandbox_networks(self):
        if not hasattr(self,"_sandbox_net_map"): self._sandbox_net_map={}
        return self._sandbox_net_map
    @property
    def _markers(self):
        if not hasattr(self, "_marker_map"): self._marker_map={}
        return self._marker_map
    @property
    def _event_log(self):
        if not hasattr(self, "_events"): self._events=[]; self._event_seq=0
        return self._events
    @property
    def _emit_lock(self):
        lock=getattr(self,"_event_lock",None)
        if lock is None:
            lock=threading.Lock(); self._event_lock=lock
        return lock
    def _emit(self, kind, branch_name=None, **detail):
        """Bounded local event journal for the dashboard live stream.
        Detail values are scalars only, strings truncated: exec input /
        output / commands are never journalled (they may carry secrets)."""
        clean={}
        for k,v in detail.items():
            if isinstance(v,bool) or v is None: clean[k]=v
            elif isinstance(v,int) and abs(v) <= 10**18: clean[k]=v
            elif isinstance(v,float) and v==v and abs(v)!=float("inf"): clean[k]=v
            elif isinstance(v,str): clean[k]="".join(
                c if not 0xD800 <= ord(c) <= 0xDFFF else "?"
                for c in v[:200])
        with self._emit_lock:
            self._event_seq=getattr(self,"_event_seq",0)+1
            try:
                now = self.clock()
            except Exception:
                now = 0.0  # journalling must never mask the operation
            if isinstance(now, bool) or not isinstance(now, (int, float)) \
                    or now != now or now in (float("inf"), float("-inf")):
                now = 0.0  # a broken clock must not poison JSON with NaN
            ev={"seq":self._event_seq,"kind":str(kind)[:64],
                "branch":None if branch_name is None else str(branch_name)[:200],
                "at":round(float(now),3),"wall":round(time.time(),3),
                "detail":clean}
            log=self._event_log; log.append(ev)
            if len(log)>2000: del log[:len(log)-2000]
            return ev
    def events(self, since=0, limit=200):
        """Journal events with seq > since (oldest first, capped)."""
        if isinstance(since,bool) or not isinstance(since,int) or since<0:
            raise ValueError("since must be an int >= 0")
        if isinstance(limit,bool) or not isinstance(limit,int) or limit<1:
            raise ValueError("limit must be an int >= 1")
        limit=min(limit,1000)
        with self._emit_lock:
            snapshot=list(self._event_log)
        out = []
        for e in snapshot:
            if not isinstance(e, dict) or not isinstance(e.get("seq"), int) \
                    or isinstance(e.get("seq"), bool):
                continue  # crafted journal rows never crash readers
            if e["seq"] > since:
                detail = e.get("detail")
                out.append(dict(e, detail=dict(detail)
                                if isinstance(detail, dict) else {}))
                if len(out) >= limit:
                    break
        return out
    def _unique_name(self, wanted: str) -> str:
        with self._reg_lock:
            if wanted not in self.branches \
                    and wanted not in self._reserved:
                return wanted
            n = 2
            while f"{wanted}-{n}" in self.branches \
                    or f"{wanted}-{n}" in self._reserved:
                n += 1
            return f"{wanted}-{n}"
    def _reserve_names(self, prefix, count):
        """Atomically reserve fork branch names. Two concurrent
        forks (threads or coroutines) with the same prefix used to
        pick identical names, then the second _register overwrote
        the first branch in the registry -- its machine leaked and
        discard(name) removed the wrong machine."""
        with self._reg_lock:
            names = []
            for i in range(count):
                wanted = f"{prefix}-{i}"
                name, n = wanted, 2
                while name in self.branches or name in self._reserved \
                        or name in names:
                    name = f"{wanted}-{n}"
                    n += 1
                names.append(name)
            self._reserved.update(names)
            return names
    def _release_names(self, names):
        with self._reg_lock:
            self._reserved.difference_update(names)

    def _register(self, name, machine, point, egress_label, ttl,
                  parent=None, egress_value=None, network=None,
                  own_network=False) -> Branch:
        # A NaN/inf clock would mint a branch that never expires.
        now = _finite_now(self.clock(), "clock")
        ttl = _validate_ttl(self.default_ttl if ttl is None else ttl)
        branch = Branch(name=name, machine=machine, point=point,
                        egress=egress_label, created_at=now,
                        expires_at=None if ttl is None else now + ttl,
                        parent=parent, last_activity=now,
                        network_name=getattr(network,"name",None),
                        network_id=getattr(network,"id",None),
                        own_network=bool(own_network and network is not None),
                        egress_value=egress_value)
        with self._reg_lock:
            # Never overwrite a live registry entry: the overwritten
            # branch's machine becomes unreachable and leaks, and
            # discard(name) would then remove the wrong machine.
            if name in self.branches:
                raise ValueError(
                    f"branch name {name!r} is already registered")
            self.branches[name] = branch
        try:
            self._emit("branch.registered", name, egress=egress_label,
                       parent=parent, machine=machine.id, point=point.id)
        except BaseException:
            # Atomic register: a half-registered branch must not
            # stay in the registry when the caller cleans the
            # machine up (and fork cleanup must never pop a
            # pre-existing entry of the same name).
            with self._reg_lock:
                if self.branches.get(name) is branch:
                    del self.branches[name]
            raise
        return branch

    def _claim_discard(self, branch, force) -> bool:
        # force="false" is truthy: it must never bypass the
        # unverified-branch discard guard.
        _strict_bool(force, "force")
        """Atomically claim a branch for discard. Two concurrent
        discards used to both pass the check-then-add and both
        remove the machine (second del raised KeyError, or removed
        a same-name successor). Returns False when already gone /
        already being discarded."""
        with self._reg_lock:
            if self.branches.get(branch.name) is not branch:
                return False
            if branch.name in self._discarding:
                return False
            if branch.verified is not True and not force:
                raise RuntimeError(
                    f"refusing to discard unverified branch "
                    f"{branch.name}; verify fork first or pass force=True")
            self._discarding.add(branch.name)
            return True
    def _pop_half_registered(self, name, existing) -> None:
        """Fork register-failure cleanup: drop the entry this fork
        half-registered, never a pre-existing live branch of the
        same name (duplicate-name failure)."""
        with self._reg_lock:
            current = self.branches.get(name)
            if current is not None and current is not existing:
                del self.branches[name]
    def _check_registered(self, branch: Branch) -> None:
        if self.branches.get(branch.name) is not branch:
            raise ValueError(f"branch {branch.name!r} is not a live branch of this Branchbox")

    def marker_sha256(self, point) -> str | None:
        """Checkpoint marker hash for a point made by this box, if known."""
        point_id = getattr(point, "id", None)
        return self._markers.get(point_id) if isinstance(point_id, str) else None

    def _remember_marker(self, point_id, digest):
        # Bounded: a long-lived box checkpointing forever must not
        # grow the marker map without limit (oldest evicted; its
        # forks then verify smoke-only, fail-closed).
        if not isinstance(point_id, str) or not point_id:
            return
        markers = self._markers
        with self._reg_lock:
            markers[point_id] = digest
            while len(markers) > 10000:
                markers.pop(next(iter(markers)))

    def adopt_point(self, point, marker_sha256: str) -> None:
        """Register a checkpoint marker hash learned out of band (e.g.
        from a CLI state file) so forks of an external point can be
        content-verified instead of smoke-exec only."""
        if not isinstance(marker_sha256,str) or len(marker_sha256)!=64 \
                or any(c not in '0123456789abcdef' for c in marker_sha256):
            raise ValueError("marker_sha256 must be 64 lowercase hex chars")
        point_id = getattr(point, "id", None)
        if not isinstance(point_id, str) or not point_id or len(point_id) > 256:
            raise ValueError("point id must be a non-empty string")
        self._remember_marker(point_id, marker_sha256)

    def _check_live(self, branch: Branch) -> None:
        if branch.expired(_finite_now(self.clock(), "clock")):
            raise BranchExpired(
                f"branch {branch.name} expired (ttl elapsed); "
                "reap_expired() or rollback() from its point")

    def _record(self, branch: Branch, result: ExecResult,
                started: float, exec_kw: dict) -> ExecResult:
        branch.wall_seconds += max(0.0, self.clock() - started)
        branch.execs += 1
        data = exec_kw.get("input")
        if data is not None:
            branch.input_bytes += len(
                data.encode() if isinstance(data, str) else bytes(data))
        branch.output_bytes += len(result.output) + len(result.errors)
        branch.last = result
        branch.last_activity = self.clock()
        self._emit("exec.finished", branch.name, code=result.code,
                   egress=branch.egress, execs=branch.execs,
                   output_bytes=len(result.output)+len(result.errors),
                   wall_seconds=round(branch.wall_seconds,3))
        return result

    def _check_fork_point(self, point, acknowledge_data_disks):
        _strict_bool(acknowledge_data_disks, "acknowledge_data_disks")
        extra=sorted(set(getattr(point,'disks',{}) or {})-{'boot'})
        if extra and not acknowledge_data_disks:
            raise ValueError(f"point has data disks {extra} that fork does not copy; pass acknowledge_data_disks=True only if losing them is intended")
    def get(self, name: str) -> Branch:
        if not isinstance(name, str):
            raise KeyError(f"no branch {name!r}")
        try:
            return self.branches[name]
        except KeyError:
            raise KeyError(f"no branch {name!r}; have {sorted(self.branches)}") \
                from None

    # Identity fields bound into the attestation digest. Before this
    # binding, verify_attestation() only re-chained the timeline, so
    # branch/machine/point/egress/verified could be rewritten on an
    # exported bundle and it still verified -- the evidence could be
    # re-labelled as a different, verified, egress-off branch.
    _ATTEST_IDENTITY = ("branch", "machine", "point", "parent",
                        "egress", "verified", "marker_sha256",
                        "network", "state", "execs")

    @classmethod
    def _attestation_digest(cls, identity: dict, chain: str) -> str:
        payload = json.dumps(
            {"version": 2, "identity": identity, "chain": chain},
            sort_keys=True, separators=(",", ":"), allow_nan=False)
        return hashlib.sha256(payload.encode()).hexdigest()

    def attestation(self, branch: Branch) -> dict:
        """Hash-chained evidence bundle for one branch: identity,
        egress preset, verification, metering and the transactional
        timeline, each step chained to the previous digest and the
        final digest bound to the identity fields, so a tampered/
        reordered timeline or a re-labelled identity does not verify.
        Local evidence, not a signature -- pair with review() digest
        for keep gates."""
        self._check_registered(branch)
        timeline = branch.timeline if isinstance(branch.timeline, list) else []
        if len(timeline) > 10000:
            raise ValueError(
                "timeline over 10000 steps; attestation is bounded "
                "by design (verify_attestation refuses larger)")
        chain = "0"*64; steps=[]
        for step in timeline:
            step=_safe_step(step)
            payload = json.dumps({"prev": chain, "step": step},
                                 sort_keys=True, separators=(",",":"),
                                 allow_nan=False)
            chain = hashlib.sha256(payload.encode()).hexdigest()
            steps.append({**step, "chain": chain})
        identity = {"branch": branch.name, "machine": branch.machine.id,
                    "point": branch.point.id, "parent": branch.parent,
                    "egress": branch.egress, "verified": branch.verified,
                    "marker_sha256": branch.marker_sha256,
                    "network": branch.network_name, "state": branch.state,
                    "execs": branch.execs}
        return {"version": 2, **identity, "timeline": steps,
                "timeline_digest":
                    self._attestation_digest(identity, chain)}
    @classmethod
    def verify_attestation(cls, bundle: dict) -> bool:
        # A verifier must answer False on malformed bundles, never raise:
        # bytes/circular/NaN steps are tamper-shaped input, not crashes.
        # Version 1 bundles (identity unbound) fail closed: re-export.
        try:
            if not isinstance(bundle, dict): return False
            if bundle.get("version") != 2: return False
            # Exact key set (plus the dashboard's own chain_verified
            # verdict field): extra fields -- a forged
            # "approved": true riding a valid bundle -- must not
            # verify. chain_verified itself is never trusted here;
            # the chain is recomputed below.
            if set(bundle) - {"chain_verified"} != {
                    "version", "timeline", "timeline_digest",
                    *cls._ATTEST_IDENTITY}:
                return False
            if "chain_verified" in bundle and not isinstance(
                    bundle["chain_verified"], bool):
                return False
            identity = {}
            for field_name in cls._ATTEST_IDENTITY:
                if field_name not in bundle: return False
                identity[field_name] = bundle[field_name]
            # Strict types: "false"/1 must not pass as verified/execs
            # through JSON truthiness games.
            if not isinstance(identity["verified"], bool): return False
            if isinstance(identity["execs"], bool) or \
                    not isinstance(identity["execs"], int) or \
                    identity["execs"] < 0: return False
            for field_name in ("branch", "machine", "point"):
                if not isinstance(identity[field_name], str) or \
                        not identity[field_name] \
                        or len(identity[field_name]) > 512: return False
            if identity["execs"] > 10 ** 12: return False
            # Documented labels only: Branch.egress is a
            # normalize_egress label (off/open/allowlist/custom for
            # raw rules) and Branch.state is running|hibernated.
            # Any other string is a forged/re-labelled bundle, even
            # if its digest was recomputed to match.
            if identity["egress"] not in ("off", "open", "allowlist",
                                          "custom"): return False
            if identity["state"] not in ("running", "hibernated"):
                return False
            for field_name in ("parent", "network"):
                if identity[field_name] is not None and (
                        not isinstance(identity[field_name], str)
                        or len(identity[field_name]) > 512):
                    return False
            marker = identity["marker_sha256"]
            if marker is not None and (not isinstance(marker, str)
                    or len(marker) != 64 or any(
                        c not in "0123456789abcdef" for c in marker)):
                return False
            timeline=bundle.get("timeline", [])
            if not isinstance(timeline, list): return False
            # Bounded work: an unbounded timeline / step is a DoS
            # against any verifier handed an untrusted bundle.
            if len(timeline) > 10000: return False
            chain="0"*64
            for step in timeline:
                if not isinstance(step, dict): return False
                raw={k:v for k,v in step.items() if k!="chain"}
                payload=json.dumps({"prev":chain,"step":raw},sort_keys=True,
                                   separators=(",",":"),allow_nan=False)
                if len(payload.encode()) > 65536: return False
                chain=hashlib.sha256(payload.encode()).hexdigest()
                step_chain = step.get("chain")
                if not isinstance(step_chain, str) or not \
                        hmac.compare_digest(chain, step_chain):
                    return False
            digest = bundle.get("timeline_digest")
            return isinstance(digest, str) and hmac.compare_digest(
                cls._attestation_digest(identity, chain), digest)
        except (TypeError,ValueError,RecursionError):
            return False
    def meter(self) -> dict:
        """Per-branch local metering (not cluster billing)."""
        try:
            now = _finite_now(self.clock(), "clock")
        except ValueError:
            now = 0.0

        def count(value):
            return value if isinstance(value, int) \
                and not isinstance(value, bool) \
                and 0 <= value <= 10**18 else 0

        def finite(value):
            if isinstance(value, bool) or not isinstance(value, (int, float)) \
                    or value != value \
                    or value in (float("inf"), float("-inf")) \
                    or abs(value) > 10**15:
                return 0.0
            return round(float(value), 3)

        def text(value):
            return value[:512] if isinstance(value, str) else None

        out = {}
        for name, b in list(self.branches.items()):
            if not isinstance(name, str):
                continue
            try:
                left = b.ttl_left(now)
            except Exception:
                left = None
            out[name] = {
                "execs": count(b.execs),
                "input_bytes": count(b.input_bytes),
                "output_bytes": count(b.output_bytes),
                "wall_seconds": finite(b.wall_seconds),
                "egress": text(b.egress), "machine": text(
                    getattr(b.machine, "id", None)),
                "parent": text(b.parent), "state": text(b.state),
                "verified": b.verified is True,
                "point": text(getattr(b.point, "id", None)),
                "ttl_left": None if left is None else finite(left),
                "last_code": None if b.last is None else (
                    b.last.code if isinstance(
                        getattr(b.last, "code", None), int)
                    and not isinstance(b.last.code, bool) else None)}
        return out

    def meter_summary(self) -> dict:
        per = self.meter()
        return {
            "branches": per,
            "branch_count": len(per),
            "execs": sum(m["execs"] for m in per.values()),
            "input_bytes": sum(m["input_bytes"] for m in per.values()),
            "output_bytes": sum(m["output_bytes"] for m in per.values()),
            "wall_seconds": round(
                sum(m["wall_seconds"] for m in per.values()), 3),
            "note": "local metering only, not cluster billing",
        }

    def dashboard_snapshot(self) -> dict:
        """Everything the dashboard renders, in one JSON-safe dict:
        per-branch metering + timeline + attestation chain status,
        aggregates by egress/state, and the event-journal tail.
        Malformed timeline rows are coerced to safe scalar fields so a
        corrupt branch can never crash (or inject into) the dashboard."""
        try:
            now=_finite_now(self.clock(), "clock")
        except ValueError:
            now=0.0
        per=self.meter(); branches={}
        by_egress={}; by_state={}; committed=rolled=total_steps=0
        for name,b in list(self.branches.items()):
            if name not in per:
                continue  # discarded between meter() and here
            egress_key = b.egress if isinstance(b.egress, str) else "custom"
            state_key = b.state if isinstance(b.state, str) else "unknown"
            by_egress[egress_key]=by_egress.get(egress_key,0)+1
            by_state[state_key]=by_state.get(state_key,0)+1
            steps=[]
            for raw in (b.timeline if isinstance(b.timeline,list) else []):
                if not isinstance(raw,dict): continue
                step={"label":str(raw.get("label",""))[:200],
                      "point":str(raw.get("point",""))[:200],
                      "code":raw.get("code") if isinstance(raw.get("code"),int)
                             and not isinstance(raw.get("code"),bool) else None,
                      "committed":bool(raw.get("committed")),
                      "rolled_back":bool(raw.get("rolled_back")),
                      "error":bool(raw.get("error"))}
                steps.append(step); total_steps+=1
                committed+=step["committed"]; rolled+=step["rolled_back"]
                if len(steps) > 2000:
                    # Totals keep counting; only the render tail
                    # (latest 1000) is retained, so a crafted giant
                    # timeline cannot grow this snapshot unbounded.
                    del steps[:1000]
            # Bounded render: totals count every step, the page
            # shows the latest 1000. Attestation verify is capped
            # at 10000 steps by design; past that the dashboard
            # must say unverified, not burn unbounded CPU per poll
            # re-chaining a giant timeline.
            if len(b.timeline if isinstance(b.timeline, list)
                   else []) <= 10000:
                bundle=self.attestation(b)
                attest={"timeline_digest":bundle["timeline_digest"],
                        "chain_verified":
                            self.verify_attestation(bundle),
                        "steps":len(b.timeline)
                        if isinstance(b.timeline, list) else 0}
            else:
                attest={"timeline_digest":"0"*64,
                        "chain_verified":False,
                        "steps":len(b.timeline)
                        if isinstance(b.timeline, list) else 0}

            def age(value):
                if isinstance(value, (int, float)) \
                        and not isinstance(value, bool) \
                        and value == value \
                        and value not in (float("inf"), float("-inf")) \
                        and abs(value) <= 253402300799:
                    return round(max(0.0, now - float(value)), 3)
                return 0.0

            branches[name]={**per[name],
                "age_seconds":age(b.created_at),
                "idle_seconds":age(b.last_activity),
                "network":b.network_name[:512]
                if isinstance(b.network_name, str) else None,
                "timeline":steps[-1000:],
                "attestation":attest}
        summary=self.meter_summary()
        return {"generated_at":round(time.time(),3),
                "branch_count":summary["branch_count"],
                "execs":summary["execs"],
                "input_bytes":summary["input_bytes"],
                "output_bytes":summary["output_bytes"],
                "wall_seconds":summary["wall_seconds"],
                "verified_count":sum(1 for b in list(self.branches.values())
                                     if getattr(b, "verified", None) is True),
                "by_egress":by_egress,"by_state":by_state,
                "timeline":{"committed":committed,"rolled_back":rolled,
                            "steps":total_steps},
                "branches":branches,
                "events":self.events(since=max(0,getattr(self,"_event_seq",0)-100)),
                "event_seq":getattr(self,"_event_seq",0),
                "note":summary["note"]}


def _rollback_prefix(name):
    if not isinstance(name,str) or not name or len(name)>128 \
            or not all(c.isalnum() or c in '-_' for c in name) \
            or not name[0].isalnum():
        raise ValueError(f"bad rollback name: {name!r}")
    return name[:64].rstrip("-_")

def _adopt_replaced(fresh, replace, name, ttl):
    """A rollback replacing a branch is the same logical branch on a
    fresh machine: identity, TTL, lineage and metering carry over.
    Without this a failed transactional step silently made the branch
    immortal (TTL dropped), reset its metering, and renamed it
    branch-0 -> branch-0-0 -> branch-0-0-0 ... until the prefix bound
    broke rollback entirely."""
    fresh.egress = replace.egress
    fresh.egress_value = replace.egress_value
    fresh.parent = replace.parent
    fresh.created_at = replace.created_at
    fresh.execs = replace.execs
    fresh.input_bytes = replace.input_bytes
    fresh.output_bytes = replace.output_bytes
    fresh.wall_seconds = replace.wall_seconds
    fresh.last = replace.last
    fresh.last_activity = replace.last_activity
    fresh.timeline = list(replace.timeline) \
        if isinstance(replace.timeline,list) else []
    if ttl is None:
        fresh.expires_at = replace.expires_at
    return fresh

@dataclass
class Branchbox(_Base):
    client: object                      # virtax.Client
    network: object = None              # virtax Network, created lazily
    branches: dict[str, Branch] = field(default_factory=dict)
    clock: Clock = time.monotonic       # injectable for TTL tests
    default_ttl: float | None = None    # seconds; None = branches live on
    max_output_bytes: int = 16*1024*1024  # per-run exec output cap
    _network_lock: object = field(default_factory=threading.Lock,
                                  repr=False, compare=False)
    # Eager (not lazy) so parallel run_all threads cannot race creating
    # the lock/journal/marker containers themselves.
    _event_lock: object = field(default_factory=threading.Lock,
                                repr=False, compare=False)
    _events: list = field(default_factory=list, repr=False, compare=False)
    _event_seq: int = field(default=0, repr=False, compare=False)
    _discarding_set: set = field(default_factory=set,
                                 repr=False, compare=False)
    _marker_map: dict = field(default_factory=dict,
                              repr=False, compare=False)
    _sandbox_net_map: dict = field(default_factory=dict,
                                   repr=False, compare=False)
    _registry_lock: object = field(default_factory=threading.RLock,
                                   repr=False, compare=False)
    _reserved_names: set = field(default_factory=set,
                                 repr=False, compare=False)

    # -- setup -----------------------------------------------------------
    def ensure_network(self, name: str = "branchbox"):
        _validate_name(name, "network name", max_len=128)
        with self._network_lock:
            if self.network is None:
                self.network = self.client.network.create(name=name)
            return self.network

    def sandbox(self, image_ref, *, name: str = "sandbox",
                cpus: int = 2, memory: int = GiB(2), egress="off",
                allow=None, command=None, args=None, env=None,
                isolate: bool = True,
                create_timeout: float = CREATE_TIMEOUT,
                wait: bool = True) -> Machine:
        """Fresh OCI sandbox on its own network, egress off by default.
        image_ref may be a ready Image from a pre-pull."""
        _validate_name(name, "sandbox name", max_len=64)
        _strict_bool(isolate, "isolate"); _strict_bool(wait, "wait")
        env = _validate_sandbox(image_ref, cpus, memory, command, args, env)
        create_timeout = _validate_create_timeout(create_timeout)
        label, value = normalize_egress(egress, allow)
        network = (self.client.network.create(name=f"branchbox-{name}-{secrets.token_hex(3)}")
                   if isolate else self.ensure_network())
        try:
            image = image_ref if hasattr(image_ref, "disk") \
                else self.client.image.oci(image_ref)
            machine = self.client.machine.create(
                from_=image, name=name, cpus=cpus, memory=memory,
                command=command, args=args, env=env,
                devices=[self.client.machine.net(network, egress=value)],
                wait=wait, timeout=create_timeout)
        except BaseException as error:
            # Arrival/wait failure may still have created the
            # machine; id in structured fields must not leak.
            fields = getattr(error, "fields", None) or {}
            leaked = fields.get("machine") if isinstance(fields, dict) else None
            if leaked:
                try: self.client.machine.remove(leaked, disks="boot")
                except Exception: pass
            if isolate:
                try: self.client.network.remove(network)
                except Exception: pass
            raise
        if isolate:
            self._sandbox_networks[machine.id]=network.id
        return machine

    def discard_sandbox(self, machine) -> None:
        """Remove a sandbox machine and its per-sandbox network (if
        this box created one). Best-effort network cleanup after the
        machine is gone, so sandboxes do not leak networks."""
        try:
            self.client.machine.stop(machine, force=True, wait=True)
        except Exception:
            pass
        self.client.machine.remove(machine, disks="boot")
        network_id=self._sandbox_networks.pop(
            getattr(machine,"id",machine),None)
        if network_id:
            try: self.client.network.remove(network_id)
            except Exception: pass

    def checkpoint(self, machine, *, name: str = "checkpoint") -> Point:
        _validate_name(name, "checkpoint name", max_len=128)
        token=secrets.token_hex(32).encode()
        try:
            if self.client.machine.fs.stat(machine, MARKER_PATH).is_symlink:
                self.client.machine.fs.remove(machine, MARKER_PATH)
        except Exception:
            pass        # absent on a fresh sandbox; write below is the test
        self.client.machine.fs.write(machine, MARKER_PATH, token, mode=0o600)
        point=self.client.machine.capture(machine, name=name, wait=True)
        self._remember_marker(point.id, hashlib.sha256(token).hexdigest())
        return point
    def _verify_branch(self, branch):
        result=self.client.machine.exec(branch.machine, ["true"])
        if result.code != 0: raise RuntimeError(f"fork smoke exec failed for {branch.name}: code {result.code}")
        expected=self._markers.get(branch.point.id)
        if expected:
            digest=None
            # Jalan baru (29 Dec 2026): read_stream cut-short on
            # a just-resumed branch is transient -- retry it
            # bounded (3x, 1s/2s), then fall back to hashing
            # inside the machine via exec sha256sum, which does
            # not ride the file-stream lane at all (the exact
            # route that passed live on boxd). Only cut-short
            # retries/falls back; mismatch/oversized/missing
            # fail immediately, never retried into a pass.
            for attempt in range(3):
                try:
                    h=hashlib.sha256(); size=0
                    for chunk in self.client.machine.fs.read_stream(branch.machine, MARKER_PATH):
                        size+=len(chunk)
                        if size>4096: raise RuntimeError(f"fork marker oversized for {branch.name}")
                        h.update(chunk)
                    digest=h.hexdigest(); break
                except Exception as error:
                    # Oversized/mismatch RuntimeErrors are not
                    # cut-short, so they re-raise here unchanged;
                    # a cut-short may itself be a RuntimeError.
                    if not _is_cut_short(error):
                        raise
                    if attempt<2:
                        time.sleep(1.0*(attempt+1))
            if digest is None:
                result=self.client.machine.exec(
                    branch.machine, ["sha256sum", MARKER_PATH])
                out=getattr(result,"text","") or ""
                digest=_parse_sha256sum(out) \
                    if getattr(result,"code",None)==0 else None
                if digest is None:
                    raise RuntimeError(
                        f"fork marker unreadable for {branch.name}: "
                        "read_stream cut-short and sha256sum exec "
                        f"failed code={getattr(result,'code',None)}")
            if digest!=expected: raise RuntimeError(f"fork marker hash mismatch for {branch.name}; point disk may be empty/corrupt")
            branch.marker_sha256=expected
        # No known marker (external point) = smoke-exec only. That is
        # NOT content verification, so the branch stays unverified and
        # keep/discard guards apply until adopt_point() supplies a hash.
        branch.verified=bool(expected)
        return branch

    # -- branches ----------------------------------------------------------
    def fork(self, point: Point, count: int, *, prefix: str = "branch",
             egress="off", allow=None, ttl: float | None = None,
             egresses: Sequence | None = None,
             acknowledge_data_disks: bool = False,
             pin_point: bool = False,
             parent: str | None = None, isolate: bool = True,
             create_timeout: float = CREATE_TIMEOUT) -> list[Branch]:
        """N machines carrying on from one point, each with its own copied
        boot disk (image.point) and its own net. ``egresses`` optionally
        gives a per-branch preset list (same length as count); ``allow``
        feeds any allowlist preset. Partial failure discards the branches
        already made, so a failed fork leaks nothing."""
        _validate_fork(count, ttl, prefix)
        _strict_bool(isolate, "isolate"); _strict_bool(pin_point, "pin_point")
        if parent is not None:
            _validate_name(parent, "parent branch", max_len=200)
        # Validate the effective TTL before any machine exists
        # (register-time refusal would strand cleanup on the caller).
        _validate_ttl(self.default_ttl if ttl is None else ttl)
        create_timeout = _validate_create_timeout(create_timeout)
        if egresses is not None:
            if isinstance(egresses, (str, bytes, dict)):
                raise ValueError(
                    "egresses must be a list of presets, not one string")
            # Bounded: count<=256, so a longer/infinite iterable
            # is refused during iteration, never exhausted.
            egresses=_bounded_list(egresses, count, "egresses")
            if len(egresses) != count:
                raise ValueError("egresses must have one preset per branch")
        if allow is not None and not isinstance(allow,(str,bytes)):
            # Materialise once for every preset, bounded at the
            # allowlist cap so a generator cannot hang fork.
            allow=_bounded_list(allow, 1024, "allowlist entries")
        self._check_fork_point(point, acknowledge_data_disks)
        chosen = egresses or [egress] * count
        if allow is not None and "allowlist" not in chosen:
            raise ValueError(
                "allow= feeds an 'allowlist' preset; none of the "
                "chosen egress presets is 'allowlist', refusing to "
                "silently ignore it")
        presets = [normalize_egress(e, allow if e == "allowlist" else None)
                   for e in chosen]
        pinned = False
        if pin_point:
            self.client.point.pin(point)
            pinned = True
        made: list[Branch] = []
        names: list[str] = []
        try:
            shared = None if isolate else self.ensure_network()
            names = self._reserve_names(prefix, count)
            for name, (label, value) in zip(names, presets):
                image = self.client.image.point(point)
                # Same-network traffic is not egress-filtered (measured
                # real cluster): each branch gets its OWN network by
                # default so branches cannot reach each other laterally.
                network = shared or self.client.network.create(
                    name=f"branchbox-{name}-{secrets.token_hex(3)}")
                try:
                    machine = self.client.machine.create(
                        from_=image, name=name,
                        devices=[self.client.machine.net(network, egress=value)],
                        wait=True, timeout=create_timeout)
                except BaseException:
                    if shared is None:
                        try: self.client.network.remove(network)
                        except Exception: pass
                    raise
                existing=self.branches.get(name)
                try:
                    branch=self._register(name, machine, point, label, ttl,
                                          parent=parent, egress_value=value,
                                          network=network,
                                          own_network=shared is None)
                except BaseException:
                    self._pop_half_registered(name, existing)
                    # Register failed after the machine exists: it is
                    # in no registry (or half-registered if _emit
                    # raised after insertion), so discard() can never
                    # reach it. Remove machine + own network here or
                    # both leak on the cluster.
                    try:
                        self.client.machine.stop(machine, force=True,
                                                 wait=True)
                    except Exception: pass
                    try:
                        self.client.machine.remove(machine, disks="boot")
                    except Exception: pass
                    if shared is None:
                        try: self.client.network.remove(network)
                        except Exception: pass
                    raise
                made.append(branch); self._verify_branch(branch)
        except BaseException:
            for branch in made:
                try:
                    self.discard(branch, force=True)
                except Exception:
                    pass        # best effort; original error wins
            if pinned:
                # Only unpin a pin this fork took; a pin the caller
                # already held must survive a failed fork.
                try: self.client.point.unpin(point)
                except Exception: pass
            raise
        finally:
            self._release_names(names)
        return made

    def pin_point(self, point, *, on=None):
        """Pin a point so warm forks start without touching the pool."""
        return self.client.point.pin(point, on=on)

    def unpin_point(self, point):
        return self.client.point.unpin(point)

    def hibernate(self, branch: Branch) -> Branch:
        """Scale a branch to zero while a human decides. The branch
        keeps its memory+disk instant; wake() (or run/snapshot, which
        wake transparently) resumes it."""
        self._check_registered(branch)
        if branch.state != "hibernated":
            self.client.machine.hibernate(branch.machine, wait=True)
            branch.state = "hibernated"
            self._emit("branch.hibernated", branch.name, egress=branch.egress)
        return branch

    def wake(self, branch: Branch) -> Branch:
        self._check_registered(branch)
        if branch.state == "hibernated":
            self.client.machine.wake(branch.machine, wait=True)
            branch.state = "running"
            branch.last_activity = self.clock()
            self._emit("branch.woken", branch.name, egress=branch.egress)
        return branch

    def hibernate_idle(self, idle_seconds: float,
                       now: float | None = None) -> list[str]:
        """Hibernate every running branch idle for >= idle_seconds."""
        if isinstance(idle_seconds, bool) \
                or not isinstance(idle_seconds, (int, float)) \
                or idle_seconds != idle_seconds \
                or idle_seconds in (float("inf"),float("-inf")) \
                or not 0 <= idle_seconds <= 253402300799:
            raise ValueError("idle_seconds must be a finite number >= 0")
        now = _finite_now(self.clock() if now is None else now)
        done = []
        for branch in list(self.branches.values()):
            if branch.state == "running" and not branch.expired(now) \
                    and isinstance(branch.last_activity, (int, float)) \
                    and not isinstance(branch.last_activity, bool) \
                    and now - branch.last_activity >= idle_seconds:
                self.hibernate(branch); done.append(branch.name)
        return done

    def fork_branch(self, branch: Branch, count: int, **fork_kw) -> list[Branch]:
        """Nested fork: checkpoint a branch and fork attempts from it.
        Lineage is recorded in Branch.parent / meter(). Egress defaults
        to off (a parent allowlist is never silently inherited)."""
        self._check_registered(branch); self.wake(branch)
        point = self.checkpoint(branch.machine,
                                name=f"{branch.name}-checkpoint")
        fork_kw.setdefault("prefix", f"{branch.name}-sub"[:64].rstrip("-_"))
        return self.fork(point, count, parent=branch.name, **fork_kw)

    def hold_for_review(self, left: Branch, right: Branch,
                        root: str = "/workspace", **snapshot_kw) -> Review:
        """Review a candidate, then hibernate it while a human decides:
        it costs nothing while it waits, and keep_approved()
        re-verifies the digest while it stays frozen."""
        review = self.review(left, right, root=root, **snapshot_kw)
        self.hibernate(right)
        return review

    def set_egress(self, branch: Branch, egress, *, allow=None) -> Branch:
        """Change a live branch's egress preset on its main net device."""
        self._check_registered(branch); self._check_live(branch)
        label, value = normalize_egress(egress, allow)
        self.client.machine.set_egress(branch.machine, "main", value)
        old=branch.egress; branch.egress = label
        branch.egress_value = value
        self._emit("branch.egress_changed", branch.name, **{"from":old,"to":label})
        return branch

    def run(self, branch: Branch, command, **exec_kw) -> ExecResult:
        self._check_registered(branch); self._check_live(branch)
        command=_validate_command(command)
        _validate_exec_kw(exec_kw)
        exec_kw.setdefault("max_output_bytes", self.max_output_bytes)
        self.wake(branch)
        started = self.clock()
        result = self.client.machine.exec(branch.machine, command, **exec_kw)
        return self._record(branch, result, started, exec_kw)

    def run_all(self, branches, commands, *, parallel: bool = False,
                max_workers: int | None = None, **exec_kw) -> list[ExecResult]:
        """One command per branch, results in branch order. Sequential by
        default (transport thread-safety is the caller's call); pass
        parallel=True for a thread fan-out, or use AsyncBranchbox."""
        _strict_bool(parallel, "parallel")
        _validate_exec_kw(exec_kw)
        if max_workers is not None and (isinstance(max_workers, bool)
                or not isinstance(max_workers, int)
                or not 1 <= max_workers <= 64):
            raise ValueError("max_workers must be an int in 1..64")
        if isinstance(branches, (str, bytes, dict)) \
                or isinstance(commands, (str, bytes, dict)):
            raise ValueError("branches/commands must be lists")
        pairs = list(zip(_bounded_list(branches, 256, "branches"),
                         _bounded_list(commands, 256, "commands"),
                         strict=True))
        if len({id(b) for b, _c in pairs}) != len(pairs):
            # Same branch twice (parallel: concurrent execs + metering
            # races on one machine) is never what run_all means.
            raise ValueError("run_all branches must be distinct")
        if not parallel:
            return [self.run(b, c, **exec_kw) for b, c in pairs]
        with ThreadPoolExecutor(
                max_workers=max_workers or min(len(pairs), 64) or 1) as pool:
            return list(pool.map(lambda p: self.run(p[0], p[1], **exec_kw),
                                 pairs))

    def run_transactional(self, branch: Branch, command, *,
                          label: str = "", **exec_kw) -> Transaction:
        """Transactional shell step (parity+ vs transactional-sandbox
        entries): checkpoint first; success commits and the point
        joins the timeline; failure/exception rewinds by replacing
        the branch with a fresh fork of the pre-step point, same
        egress preset (never silently widened). The step is recorded
        on the timeline either way for attestation()."""
        self._check_registered(branch); self._check_live(branch)
        command=_validate_command(command)
        _validate_exec_kw(exec_kw)
        if not isinstance(label,str) or len(label)>200 \
                or any(ord(c) < 32 or ord(c) == 127 for c in label):
            raise ValueError("label must be a string <= 200 chars, no control chars")
        if not isinstance(branch.timeline, list):
            raise ValueError("branch timeline is not a list")
        if len(branch.timeline) >= 10000:
            raise ValueError("timeline at 10000-step attestation bound")
        self.wake(branch)
        point=self.checkpoint(branch.machine, name=f"{branch.name}-txn")
        try:
            result=self.run(branch, command, **exec_kw)
        except BaseException:
            fresh=self.rollback(point, name=branch.name, egress=(branch.egress_value
                        if branch.egress_value is not None else branch.egress),
                                replace=branch)
            fresh.timeline=list(branch.timeline)+[{"label":label,"point":point.id,"code":None,"committed":False,"rolled_back":True,"error":True}]
            raise
        committed = result.code == 0
        step={"label":label,"point":point.id,"code":result.code,
              "committed":committed,"rolled_back":not committed}
        if committed:
            branch.timeline.append(step)
            return Transaction(branch,result,point,True,False,label)
        fresh=self.rollback(point, name=branch.name, egress=(branch.egress_value
                        if branch.egress_value is not None else branch.egress),
                            replace=branch)
        fresh.timeline=list(branch.timeline)+[step]
        return Transaction(fresh,result,point,False,True,label)
    def rewind(self, branch: Branch, point=None) -> Branch:
        """Rewind a branch to a timeline point (default: latest
        committed step's point), preserving egress preset."""
        self._check_registered(branch)
        if point is None:
            timeline = branch.timeline if isinstance(branch.timeline, list) else []
            committed=[s for s in timeline
                       if isinstance(s, dict) and s.get("committed") is True]
            if not committed: raise ValueError(f"branch {branch.name} has no committed transactional step to rewind to")
            # point objects are caller-held; timeline stores ids only
            raise ValueError("pass the Point object to rewind to (timeline stores ids for attestation)")
        fresh=self.rollback(point, name=branch.name, egress=(branch.egress_value
                        if branch.egress_value is not None else branch.egress), replace=branch)
        fresh.timeline=list(branch.timeline)+[{"label":"rewind","point":point.id,"code":None,"committed":True,"rolled_back":True}]
        return fresh

    # -- filesystem diff ---------------------------------------------------
    def snapshot(self, branch: Branch, root: str = "/workspace", *,
                 max_files: int = 1000, max_dirs: int = 1000,
                 max_depth: int = 32, max_total_bytes: int = 256*1024*1024,
                 max_file_bytes: int = 1024 * 1024,
                 max_hash_bytes: int = 64*1024*1024,
                 wake: bool = True) -> dict[str, FileFingerprint]:
        """Bounded recursive fingerprint. Regular files are stream-hashed
        (never size-only below max_hash_bytes); symlinks recorded, never
        followed; directory cycles/depth/count/total bytes are bounded;
        listing size is checked against bytes actually streamed and
        the tree is re-listed and compared after reading
        (TOCTOU guard: a swap during the snapshot refuses).
        wake=False fingerprints a hibernated branch without resuming
        its agent -- the review gate depends on that."""
        self._check_registered(branch)
        _strict_bool(wake, "wake")
        root=_validate_snapshot_args(root,(max_files,max_dirs,max_depth,max_total_bytes,max_file_bytes,max_hash_bytes))
        if wake: self.wake(branch)
        out={}; seen_dirs=set(); queued_dirs={root}; total=0; files=0; stack=[(root,0)]; listed={}; visited=[]
        while stack:
            current,depth=stack.pop()
            if depth>max_depth: raise ValueError(f"snapshot over max_depth={max_depth} under {root}")
            if current in seen_dirs: raise ValueError(f"snapshot directory cycle at {current}")
            seen_dirs.add(current)
            if len(seen_dirs)>max_dirs: raise ValueError(f"snapshot over max_dirs={max_dirs} under {root}")
            visited.append(current)
            entries=_bounded_list(
                self.client.machine.fs.list(branch.machine, current),
                max_files+max_dirs, "snapshot listing")
            for entry in entries:
                path=_entry_path(current,entry)
                if not (path==root or root=='/' or path.startswith(root+'/')): raise ValueError(f"snapshot entry escapes root: {path}")
                if path in out: raise ValueError(f"duplicate snapshot path: {path}")
                listed[path]=entry
                if entry.is_symlink:
                    if files>=max_files: raise ValueError(f"snapshot over max_files={max_files} under {root}")
                    files+=1
                    target=entry.symlink or ""
                    if not isinstance(target,str): raise ValueError(f"bad symlink target: {path}")
                    tsize=len(target.encode()); total+=tsize
                    if total>max_total_bytes: raise ValueError(f"snapshot over max_total_bytes={max_total_bytes} under {root}")
                    out[path]=FileFingerprint(path,"symlink",tsize,hashlib.sha256(target.encode()).hexdigest(),False,_entry_mode(entry)); continue
                if entry.is_dir:
                    if path in queued_dirs or path in out: raise ValueError(f"duplicate/cyclic snapshot directory: {path}")
                    if len(queued_dirs)>=max_dirs: raise ValueError(f"snapshot over max_dirs={max_dirs} under {root}")
                    queued_dirs.add(path)
                    out[path]=FileFingerprint(path,"directory",0,None,False,_entry_mode(entry))
                    stack.append((path,depth+1)); continue
                if files>=max_files: raise ValueError(f"snapshot over max_files={max_files} under {root}")
                files+=1
                if isinstance(entry.size,bool) or not isinstance(entry.size,int) or entry.size<0: raise ValueError(f"bad file size: {path}")
                if entry.type!="file":
                    total+=entry.size
                    if total>max_total_bytes: raise ValueError(f"snapshot over max_total_bytes={max_total_bytes} under {root}")
                    out[path]=FileFingerprint(path,entry.type,entry.size,None,False,_entry_mode(entry)); continue
                total+=entry.size
                if total>max_total_bytes: raise ValueError(f"snapshot over max_total_bytes={max_total_bytes} under {root}")
                if entry.size>max_hash_bytes:
                    out[path]=FileFingerprint(path,entry.type,entry.size,None,True,_entry_mode(entry)); continue
                h=hashlib.sha256(); actual=0
                for chunk in self.client.machine.fs.read_stream(branch.machine,path):
                    if not isinstance(chunk,(bytes,bytearray)): raise ValueError(f"non-bytes chunk hashing {path}")
                    actual+=len(chunk)
                    if actual>entry.size or actual>max_hash_bytes: raise ValueError(f"file grew while hashing: {path}")
                    h.update(chunk)
                if actual!=entry.size: raise ValueError(f"file size mismatch for {path}: listing {entry.size}, streamed {actual}")
                out[path]=FileFingerprint(path,entry.type,actual,h.hexdigest(),False,_entry_mode(entry))
        # TOCTOU guard: re-list every visited directory and compare
        # entry signatures. A file swapped (type/size/mode/target)
        # or added/removed while hashing must not yield a
        # fingerprint mixing two states of the tree.
        relisted={}
        for current in visited:
            for entry in _bounded_list(
                    self.client.machine.fs.list(branch.machine, current),
                    max_files+max_dirs, "snapshot relisting"):
                path=_entry_path(current,entry)
                if path in relisted: raise ValueError(f"duplicate snapshot path: {path}")
                relisted[path]=entry
        if set(relisted) != set(listed):
            raise ValueError("snapshot tree changed while reading (TOCTOU swap refused; snapshot again)")
        for path, entry in listed.items():
            _check_entry_unchanged(path, entry, relisted[path])
        return out

    def diff(self, left: Branch, right: Branch, root: str = "/workspace",
             **snapshot_kw) -> FsDiff:
        return compute_diff(left.name, self.snapshot(left, root, **snapshot_kw),
                            right.name, self.snapshot(right, root, **snapshot_kw),
                            root)

    def review(self, left: Branch, right: Branch,
               root: str = "/workspace", **snapshot_kw) -> Review:
        """Diff ``right`` against reference ``left`` and bind the exact
        fingerprints into a Review a human can approve. Refuses when
        any entry is unhashed (truncated/special): a size-only digest
        cannot gate a keep. A hibernated branch is fingerprinted
        without waking its agent."""
        if left is right or getattr(left, "name", None) == getattr(right, "name", object()):
            raise ValueError(
                "review reference and candidate are the same branch; "
                "a self-review binds nothing")
        snapshot_kw.pop("wake", None)
        _validate_snapshot_kw(snapshot_kw)
        _validate_snapshot_args(root, ())
        left_snap = self.snapshot(left, root,
                                  wake=left.state != "hibernated",
                                  **snapshot_kw)
        right_snap = self.snapshot(right, root,
                                   wake=right.state != "hibernated",
                                   **snapshot_kw)
        _assert_reviewable(left_snap, right_snap)
        diff = compute_diff(left.name, left_snap, right.name, right_snap,
                            root)
        return Review(left=left.name, right=right.name, root=root,
                      diff=diff.to_dict(),
                      digest=_review_digest(left.name, right.name, root,
                                            left_snap, right_snap),
                      snapshot_kw=tuple(sorted(snapshot_kw.items())))

    def keep_approved(self, winner: Branch, review: Review, *,
                      approved_by: str, **snapshot_kw) -> Branch:
        """keep_winner behind a human gate: the branch kept must be the
        branch reviewed, unchanged since review, approved by a named
        human. This is the prompt-injection containment gate -- an agent
        that modifies its branch after review cannot inherit the
        approval. TOCTOU guard: the winner is hibernated BEFORE the
        digest is recomputed and stays hibernated through the keep, so
        its agent cannot mutate the filesystem between the check and
        the discard of the losers (previously snapshot() woke a held
        branch for re-verify, reopening exactly that window). Wake it
        explicitly when the kept branch should run again. On digest
        mismatch the winner stays hibernated, fail-closed."""
        _check_approval(winner, review, approved_by)
        left = self.branches.get(review.left)
        if left is None:
            raise RuntimeError(
                f"reference branch {review.left!r} is gone; cannot "
                "re-verify the review, refusing to keep")
        self.hibernate(winner)
        fresh = self.review(left, winner, root=review.root,
                            **(snapshot_kw or dict(review.snapshot_kw)))
        if fresh.digest != review.digest:
            raise RuntimeError(
                f"branch {winner.name!r} changed since review "
                f"(digest {review.digest[:12]}... -> "
                f"{fresh.digest[:12]}...); approval invalidated, "
                "review again before keeping")
        return self.keep_winner(winner)

    # -- lifecycle -----------------------------------------------------------
    def discard(self, branch: Branch, *, force: bool = False) -> bool:
        """Remove a branch machine + boot disk. Idempotent: discarding an
        already-discarded branch is a no-op returning False."""
        if not self._claim_discard(branch, force):
            return False
        try:
            try:
                self.wake(branch)
            except Exception:
                pass
            try:
                self.client.machine.stop(branch.machine, force=True, wait=True)
            except Exception:
                pass  # already stopped; remove below is the real test
            self.client.machine.remove(branch.machine, disks="boot")
            with self._reg_lock:
                if self.branches.get(branch.name) is branch:
                    del self.branches[branch.name]
            if branch.own_network and branch.network_id:
                try: self.client.network.remove(branch.network_id)
                except Exception: pass  # machine gone; network is orphan
            self._emit("branch.discarded", branch.name, egress=branch.egress)
            return True
        finally:
            with self._reg_lock:
                self._discarding.discard(branch.name)

    def reap_expired(self, now: float | None = None) -> list[str]:
        """Discard every branch whose TTL elapsed; returns their names."""
        # now=inf would reap (force-discard) every branch.
        now = _finite_now(self.clock() if now is None else now)
        reaped = []
        for branch in list(self.branches.values()):
            if branch.expired(now) and self.discard(branch, force=True):
                reaped.append(branch.name)
        return reaped

    def keep_winner(self, winner: Branch) -> Branch:
        """Discard every other branch; the winner stays and its TTL is
        cleared (kept means kept). All discards are attempted even if one
        fails; failures are reported together and those branches stay
        registered so the caller can retry."""
        if not isinstance(getattr(winner, "name", None), str) \
                or self.branches.get(winner.name) is not winner:
            raise ValueError(f"winner {winner.name!r} is not a live branch")
        if winner.verified is not True:
            raise RuntimeError(f"winner {winner.name!r} is unverified; refusing to discard other branches")
        errors = []
        for branch in list(self.branches.values()):
            if branch is winner:
                continue
            try:
                self.discard(branch)
            except Exception as exc:            # keep going, report all
                errors.append(f"{branch.name}: {exc}")
        if errors:
            raise RuntimeError("keep_winner could not discard: "
                               + "; ".join(errors))
        winner.expires_at = None
        return winner

    def rollback(self, point: Point, *, name: str = "rollback",
                 egress="off", allow=None, ttl: float | None = None,
                 replace: Branch | None = None) -> Branch:
        """Start again from the point. With ``replace``, the old branch is
        discarded only after the new one is running, so a failed rollback
        leaves the old branch untouched."""
        fresh = self.fork(point, 1, prefix=_rollback_prefix(name),
                          egress=egress, allow=allow, ttl=ttl)[0]
        if replace is not None and replace is not fresh:
            try:
                self.discard(replace, force=True)
            except BaseException:
                # Failed rollback leaves the old branch untouched --
                # and must not leak the fresh one either.
                try:
                    self.discard(fresh, force=True)
                except Exception:
                    pass
                raise
            _adopt_replaced(fresh, replace, name, ttl)
            if name == replace.name and fresh.name != name:
                with self._reg_lock:
                    # A concurrent fork may have taken the freed
                    # name; never overwrite its registry entry
                    # (that leaks its machine). Keep the unique
                    # fork name instead.
                    if name not in self.branches \
                            and self.branches.get(fresh.name) is fresh:
                        del self.branches[fresh.name]
                        fresh.name = name
                        self.branches[name] = fresh
        return fresh


@dataclass
class AsyncBranchbox(_Base):
    client: object                      # virtax.AsyncClient
    network: object = None
    branches: dict[str, Branch] = field(default_factory=dict)
    clock: Clock = time.monotonic
    default_ttl: float | None = None
    max_output_bytes: int = 16*1024*1024
    # Lazy per running loop (see ensure_network): an asyncio.Lock
    # created at construction can bind to a loop that is wrong or
    # already closed by the time the box is used (asyncio.run()
    # twice, box built outside async context).
    _network_lock: object = field(default=None,
                                  repr=False, compare=False)
    _network_lock_loop: object = field(default=None,
                                       repr=False, compare=False)
    _network_lock_guard: object = field(
        default_factory=threading.Lock, repr=False, compare=False)
    # Eager (not lazy) so parallel run_all threads cannot race creating
    # the lock/journal/marker containers themselves.
    _event_lock: object = field(default_factory=threading.Lock,
                                repr=False, compare=False)
    _events: list = field(default_factory=list, repr=False, compare=False)
    _event_seq: int = field(default=0, repr=False, compare=False)
    _discarding_set: set = field(default_factory=set,
                                 repr=False, compare=False)
    _marker_map: dict = field(default_factory=dict,
                              repr=False, compare=False)
    _sandbox_net_map: dict = field(default_factory=dict,
                                   repr=False, compare=False)
    _registry_lock: object = field(default_factory=threading.RLock,
                                   repr=False, compare=False)
    _reserved_names: set = field(default_factory=set,
                                 repr=False, compare=False)

    async def ensure_network(self, name: str = "branchbox"):
        _validate_name(name, "network name", max_len=128)
        loop = asyncio.get_running_loop()
        with self._network_lock_guard:
            if self._network_lock is None or \
                    self._network_lock_loop is not loop or \
                    self._network_lock_loop.is_closed():
                self._network_lock = asyncio.Lock()
                self._network_lock_loop = loop
            lock = self._network_lock
        async with lock:
            if self.network is None:
                self.network = await self.client.network.create(name=name)
            return self.network

    async def sandbox(self, image_ref, *, name: str = "sandbox",
                      cpus: int = 2, memory: int = GiB(2), egress="off",
                      allow=None, command=None, args=None, env=None,
                isolate: bool = True,
                      create_timeout: float = CREATE_TIMEOUT,
                      wait: bool = True) -> Machine:
        _validate_name(name, "sandbox name", max_len=64)
        _strict_bool(isolate, "isolate"); _strict_bool(wait, "wait")
        env = _validate_sandbox(image_ref, cpus, memory, command, args, env)
        create_timeout = _validate_create_timeout(create_timeout)
        label, value = normalize_egress(egress, allow)
        network = (await self.client.network.create(
            name=f"branchbox-{name}-{secrets.token_hex(3)}")
            if isolate else await self.ensure_network())
        try:
            image = image_ref if hasattr(image_ref, "disk") \
                else await self.client.image.oci(image_ref)
            machine = await self.client.machine.create(
                from_=image, name=name, cpus=cpus, memory=memory,
                command=command, args=args, env=env,
                devices=[self.client.machine.net(network, egress=value)],
                wait=wait, timeout=create_timeout)
        except BaseException as error:
            fields = getattr(error, "fields", None) or {}
            leaked = fields.get("machine") if isinstance(fields, dict) else None
            if leaked:
                try: await self.client.machine.remove(leaked, disks="boot")
                except Exception: pass
            if isolate:
                try: await self.client.network.remove(network)
                except Exception: pass
            raise
        if isolate:
            self._sandbox_networks[machine.id]=network.id
        return machine

    async def discard_sandbox(self, machine) -> None:
        try:
            await self.client.machine.stop(machine, force=True, wait=True)
        except Exception:
            pass
        await self.client.machine.remove(machine, disks="boot")
        network_id=self._sandbox_networks.pop(
            getattr(machine,"id",machine),None)
        if network_id:
            try: await self.client.network.remove(network_id)
            except Exception: pass

    async def checkpoint(self, machine, *, name: str = "checkpoint") -> Point:
        _validate_name(name, "checkpoint name", max_len=128)
        token=secrets.token_hex(32).encode()
        try:
            if (await self.client.machine.fs.stat(machine, MARKER_PATH)).is_symlink:
                await self.client.machine.fs.remove(machine, MARKER_PATH)
        except Exception:
            pass
        await self.client.machine.fs.write(machine, MARKER_PATH, token, mode=0o600)
        point=await self.client.machine.capture(machine, name=name, wait=True)
        self._remember_marker(point.id, hashlib.sha256(token).hexdigest())
        return point
    async def _verify_branch(self, branch):
        result=await self.client.machine.exec(branch.machine, ["true"])
        if result.code != 0: raise RuntimeError(f"fork smoke exec failed for {branch.name}: code {result.code}")
        expected=self._markers.get(branch.point.id)
        if expected:
            digest=None
            # Async twin of the sync cut-short retry + exec
            # sha256sum fallback; same fail-closed rules.
            for attempt in range(3):
                try:
                    h=hashlib.sha256(); size=0
                    async for chunk in self.client.machine.fs.read_stream(branch.machine, MARKER_PATH):
                        size+=len(chunk)
                        if size>4096: raise RuntimeError(f"fork marker oversized for {branch.name}")
                        h.update(chunk)
                    digest=h.hexdigest(); break
                except Exception as error:
                    # Oversized/mismatch RuntimeErrors are not
                    # cut-short, so they re-raise here unchanged;
                    # a cut-short may itself be a RuntimeError.
                    if not _is_cut_short(error):
                        raise
                    if attempt<2:
                        await asyncio.sleep(1.0*(attempt+1))
            if digest is None:
                result=await self.client.machine.exec(
                    branch.machine, ["sha256sum", MARKER_PATH])
                out=getattr(result,"text","") or ""
                digest=_parse_sha256sum(out) \
                    if getattr(result,"code",None)==0 else None
                if digest is None:
                    raise RuntimeError(
                        f"fork marker unreadable for {branch.name}: "
                        "read_stream cut-short and sha256sum exec "
                        f"failed code={getattr(result,'code',None)}")
            if digest!=expected: raise RuntimeError(f"fork marker hash mismatch for {branch.name}; point disk may be empty/corrupt")
            branch.marker_sha256=expected
        # No known marker (external point) = smoke-exec only. That is
        # NOT content verification, so the branch stays unverified and
        # keep/discard guards apply until adopt_point() supplies a hash.
        branch.verified=bool(expected)
        return branch

    async def fork(self, point: Point, count: int, *, prefix: str = "branch",
                   egress="off", allow=None, ttl: float | None = None,
                   egresses: Sequence | None = None,
                   acknowledge_data_disks: bool = False,
                   pin_point: bool = False,
                   parent: str | None = None, isolate: bool = True,
                   create_timeout: float = CREATE_TIMEOUT) -> list[Branch]:
        """Concurrent fork: all branch machines are created in parallel.
        Partial failure discards the branches that did come up."""
        _validate_fork(count, ttl, prefix)
        _strict_bool(isolate, "isolate"); _strict_bool(pin_point, "pin_point")
        if parent is not None:
            _validate_name(parent, "parent branch", max_len=200)
        # Validate the effective TTL before any machine exists
        # (register-time refusal would strand cleanup on the caller).
        _validate_ttl(self.default_ttl if ttl is None else ttl)
        create_timeout = _validate_create_timeout(create_timeout)
        if egresses is not None:
            if isinstance(egresses, (str, bytes, dict)):
                raise ValueError(
                    "egresses must be a list of presets, not one string")
            # Bounded: count<=256, so a longer/infinite iterable
            # is refused during iteration, never exhausted.
            egresses=_bounded_list(egresses, count, "egresses")
            if len(egresses) != count:
                raise ValueError("egresses must have one preset per branch")
        if allow is not None and not isinstance(allow,(str,bytes)):
            # Materialise once for every preset, bounded at the
            # allowlist cap so a generator cannot hang fork.
            allow=_bounded_list(allow, 1024, "allowlist entries")
        self._check_fork_point(point, acknowledge_data_disks)
        chosen = egresses or [egress] * count
        if allow is not None and "allowlist" not in chosen:
            raise ValueError(
                "allow= feeds an 'allowlist' preset; none of the "
                "chosen egress presets is 'allowlist', refusing to "
                "silently ignore it")
        presets = [normalize_egress(e, allow if e == "allowlist" else None)
                   for e in chosen]
        pinned = False
        if pin_point:
            await self.client.point.pin(point)
            pinned = True
        created: list[Branch] = []
        names: list[str] = []
        try:
            shared = None if isolate else await self.ensure_network()
            names = self._reserve_names(prefix, count)

            async def make(name, label, value):
                image = await self.client.image.point(point)
                network = shared or await self.client.network.create(
                    name=f"branchbox-{name}-{secrets.token_hex(3)}")
                try:
                    machine = await self.client.machine.create(
                        from_=image, name=name,
                        devices=[self.client.machine.net(network, egress=value)],
                        wait=True, timeout=create_timeout)
                except BaseException:
                    if shared is None:
                        try: await self.client.network.remove(network)
                        except Exception: pass
                    raise
                existing=self.branches.get(name)
                try:
                    branch=self._register(name, machine, point, label, ttl,
                                          parent=parent, egress_value=value,
                                          network=network,
                                          own_network=shared is None)
                except BaseException:
                    self._pop_half_registered(name, existing)
                    # Register failed after the machine exists: no
                    # registry entry reaches it, so remove machine +
                    # own network here or both leak (sync mirror).
                    try:
                        await self.client.machine.stop(
                            machine, force=True, wait=True)
                    except Exception: pass
                    try:
                        await self.client.machine.remove(
                            machine, disks="boot")
                    except Exception: pass
                    if shared is None:
                        try: await self.client.network.remove(network)
                        except Exception: pass
                    raise
                # Track before verify: a verify failure must still clean up
                # the registered branch+machine, not leak them.
                created.append(branch)
                return await self._verify_branch(branch)

            results = await asyncio.gather(
                *(make(n, label, value) for n, (label, value)
                  in zip(names, presets)),
                return_exceptions=True)
        except BaseException:
            # Includes cancellation of the gather itself, where the
            # per-branch results never arrive.
            for branch in created:
                try:
                    await asyncio.shield(
                        self.discard(branch, force=True))
                except Exception:
                    pass
            if pinned:
                try:
                    await asyncio.shield(
                        self.client.point.unpin(point))
                except Exception: pass
            raise
        finally:
            # Every created branch is registered by now (or being
            # discarded by identity), so releasing names is safe.
            self._release_names(names)
        made = [r for r in results if isinstance(r, Branch)]
        errors = [r for r in results if isinstance(r, BaseException)]
        if errors:
            for branch in created:
                try:
                    await self.discard(branch, force=True)
                except Exception:
                    pass
            if pinned:
                # Only unpin a pin this fork took.
                try: await self.client.point.unpin(point)
                except Exception: pass
            raise errors[0]
        # gather preserves input order; made is already in branch order
        return made

    async def pin_point(self, point, *, on=None):
        return await self.client.point.pin(point, on=on)

    async def unpin_point(self, point):
        return await self.client.point.unpin(point)

    async def hibernate(self, branch: Branch) -> Branch:
        self._check_registered(branch)
        if branch.state != "hibernated":
            await self.client.machine.hibernate(branch.machine, wait=True)
            branch.state = "hibernated"
            self._emit("branch.hibernated", branch.name, egress=branch.egress)
        return branch

    async def wake(self, branch: Branch) -> Branch:
        self._check_registered(branch)
        if branch.state == "hibernated":
            await self.client.machine.wake(branch.machine, wait=True)
            branch.state = "running"
            branch.last_activity = self.clock()
            self._emit("branch.woken", branch.name, egress=branch.egress)
        return branch

    async def hibernate_idle(self, idle_seconds: float,
                             now: float | None = None) -> list[str]:
        if isinstance(idle_seconds, bool) \
                or not isinstance(idle_seconds, (int, float)) \
                or idle_seconds != idle_seconds \
                or idle_seconds in (float("inf"),float("-inf")) \
                or not 0 <= idle_seconds <= 253402300799:
            raise ValueError("idle_seconds must be a finite number >= 0")
        now = _finite_now(self.clock() if now is None else now)
        done = []
        for branch in list(self.branches.values()):
            if branch.state == "running" and not branch.expired(now) \
                    and isinstance(branch.last_activity, (int, float)) \
                    and not isinstance(branch.last_activity, bool) \
                    and now - branch.last_activity >= idle_seconds:
                await self.hibernate(branch); done.append(branch.name)
        return done

    async def fork_branch(self, branch: Branch, count: int,
                          **fork_kw) -> list[Branch]:
        self._check_registered(branch); await self.wake(branch)
        point = await self.checkpoint(branch.machine,
                                      name=f"{branch.name}-checkpoint")
        fork_kw.setdefault("prefix", f"{branch.name}-sub"[:64].rstrip("-_"))
        return await self.fork(point, count, parent=branch.name, **fork_kw)

    async def hold_for_review(self, left: Branch, right: Branch,
                              root: str = "/workspace",
                              **snapshot_kw) -> Review:
        review = await self.review(left, right, root=root, **snapshot_kw)
        await self.hibernate(right)
        return review

    async def set_egress(self, branch: Branch, egress, *, allow=None) -> Branch:
        self._check_registered(branch)
        label, value = normalize_egress(egress, allow)
        await self.client.machine.set_egress(branch.machine, "main", value)
        old=branch.egress; branch.egress = label
        branch.egress_value = value
        self._emit("branch.egress_changed", branch.name, **{"from":old,"to":label})
        return branch

    async def run(self, branch: Branch, command, **exec_kw) -> ExecResult:
        self._check_registered(branch); self._check_live(branch)
        command=_validate_command(command)
        _validate_exec_kw(exec_kw)
        exec_kw.setdefault("max_output_bytes", self.max_output_bytes)
        await self.wake(branch)
        started = self.clock()
        result = await self.client.machine.exec(branch.machine, command,
                                                **exec_kw)
        return self._record(branch, result, started, exec_kw)

    async def run_all(self, branches, commands, *,
                      return_exceptions: bool = False,
                      **exec_kw) -> list:
        """Async fan-out: one command per branch, all in flight at once,
        results in branch order. With return_exceptions=True a failed
        branch yields its exception in place instead of cancelling peers."""
        _strict_bool(return_exceptions, "return_exceptions")
        _validate_exec_kw(exec_kw)
        if isinstance(branches, (str, bytes, dict)) \
                or isinstance(commands, (str, bytes, dict)):
            raise ValueError("branches/commands must be lists")
        pairs = list(zip(_bounded_list(branches, 256, "branches"),
                         _bounded_list(commands, 256, "commands"),
                         strict=True))
        if len({id(b) for b, _c in pairs}) != len(pairs):
            raise ValueError("run_all branches must be distinct")
        return await asyncio.gather(
            *(self.run(b, c, **exec_kw) for b, c in pairs),
            return_exceptions=return_exceptions)

    async def run_transactional(self, branch: Branch, command, *,
                                label: str = "", **exec_kw) -> Transaction:
        self._check_registered(branch); self._check_live(branch)
        command=_validate_command(command)
        _validate_exec_kw(exec_kw)
        if not isinstance(label,str) or len(label)>200 \
                or any(ord(c) < 32 or ord(c) == 127 for c in label):
            raise ValueError("label must be a string <= 200 chars, no control chars")
        if not isinstance(branch.timeline, list):
            raise ValueError("branch timeline is not a list")
        if len(branch.timeline) >= 10000:
            raise ValueError("timeline at 10000-step attestation bound")
        await self.wake(branch)
        point=await self.checkpoint(branch.machine, name=f"{branch.name}-txn")
        try:
            result=await self.run(branch, command, **exec_kw)
        except BaseException:
            fresh=await self.rollback(point, name=branch.name, egress=(branch.egress_value
                        if branch.egress_value is not None else branch.egress), replace=branch)
            fresh.timeline=list(branch.timeline)+[{"label":label,"point":point.id,"code":None,"committed":False,"rolled_back":True,"error":True}]
            raise
        committed=result.code==0
        step={"label":label,"point":point.id,"code":result.code,"committed":committed,"rolled_back":not committed}
        if committed:
            branch.timeline.append(step)
            return Transaction(branch,result,point,True,False,label)
        fresh=await self.rollback(point, name=branch.name, egress=(branch.egress_value
                        if branch.egress_value is not None else branch.egress), replace=branch)
        fresh.timeline=list(branch.timeline)+[step]
        return Transaction(fresh,result,point,False,True,label)

    async def rewind(self, branch: Branch, point=None) -> Branch:
        """Async mirror of Branchbox.rewind (was missing: the async
        surface silently lacked a sync method)."""
        self._check_registered(branch)
        if point is None:
            timeline = branch.timeline if isinstance(branch.timeline, list) else []
            committed=[s for s in timeline
                       if isinstance(s, dict) and s.get("committed") is True]
            if not committed: raise ValueError(f"branch {branch.name} has no committed transactional step to rewind to")
            raise ValueError("pass the Point object to rewind to (timeline stores ids for attestation)")
        fresh=await self.rollback(point, name=branch.name, egress=(branch.egress_value
                        if branch.egress_value is not None else branch.egress), replace=branch)
        fresh.timeline=list(branch.timeline)+[{"label":"rewind","point":point.id,"code":None,"committed":True,"rolled_back":True}]
        return fresh

    async def snapshot(self, branch: Branch, root: str = "/workspace", *,
                       max_files: int = 1000, max_dirs: int = 1000,
                       max_depth: int = 32, max_total_bytes: int = 256*1024*1024,
                       max_file_bytes: int = 1024 * 1024,
                       max_hash_bytes: int = 64*1024*1024,
                       wake: bool = True) -> dict[str, FileFingerprint]:
        self._check_registered(branch)
        root=_validate_snapshot_args(root,(max_files,max_dirs,max_depth,max_total_bytes,max_file_bytes,max_hash_bytes))
        if wake: await self.wake(branch)
        out={}; seen_dirs=set(); queued_dirs={root}; total=0; files=0; stack=[(root,0)]; listed={}; visited=[]
        while stack:
            current,depth=stack.pop()
            if depth>max_depth: raise ValueError(f"snapshot over max_depth={max_depth} under {root}")
            if current in seen_dirs: raise ValueError(f"snapshot directory cycle at {current}")
            seen_dirs.add(current)
            if len(seen_dirs)>max_dirs: raise ValueError(f"snapshot over max_dirs={max_dirs} under {root}")
            visited.append(current)
            entries=await self.client.machine.fs.list(branch.machine,current)
            if len(entries)>max_files+max_dirs: raise ValueError(f"snapshot listing over bounds under {current}")
            for entry in entries:
                path=_entry_path(current,entry)
                if not (path==root or root=='/' or path.startswith(root+'/')): raise ValueError(f"snapshot entry escapes root: {path}")
                if path in out: raise ValueError(f"duplicate snapshot path: {path}")
                listed[path]=entry
                if entry.is_symlink:
                    if files>=max_files: raise ValueError(f"snapshot over max_files={max_files} under {root}")
                    files+=1
                    target=entry.symlink or ""
                    if not isinstance(target,str): raise ValueError(f"bad symlink target: {path}")
                    tsize=len(target.encode()); total+=tsize
                    if total>max_total_bytes: raise ValueError(f"snapshot over max_total_bytes={max_total_bytes} under {root}")
                    out[path]=FileFingerprint(path,"symlink",tsize,hashlib.sha256(target.encode()).hexdigest(),False,_entry_mode(entry)); continue
                if entry.is_dir:
                    if path in queued_dirs or path in out: raise ValueError(f"duplicate/cyclic snapshot directory: {path}")
                    if len(queued_dirs)>=max_dirs: raise ValueError(f"snapshot over max_dirs={max_dirs} under {root}")
                    queued_dirs.add(path)
                    out[path]=FileFingerprint(path,"directory",0,None,False,_entry_mode(entry))
                    stack.append((path,depth+1)); continue
                if files>=max_files: raise ValueError(f"snapshot over max_files={max_files} under {root}")
                files+=1
                if isinstance(entry.size,bool) or not isinstance(entry.size,int) or entry.size<0: raise ValueError(f"bad file size: {path}")
                if entry.type!="file":
                    total+=entry.size
                    if total>max_total_bytes: raise ValueError(f"snapshot over max_total_bytes={max_total_bytes} under {root}")
                    out[path]=FileFingerprint(path,entry.type,entry.size,None,False,_entry_mode(entry)); continue
                total+=entry.size
                if total>max_total_bytes: raise ValueError(f"snapshot over max_total_bytes={max_total_bytes} under {root}")
                if entry.size>max_hash_bytes:
                    out[path]=FileFingerprint(path,entry.type,entry.size,None,True,_entry_mode(entry)); continue
                h=hashlib.sha256(); actual=0
                async for chunk in self.client.machine.fs.read_stream(branch.machine,path):
                    if not isinstance(chunk,(bytes,bytearray)): raise ValueError(f"non-bytes chunk hashing {path}")
                    actual+=len(chunk)
                    if actual>entry.size or actual>max_hash_bytes: raise ValueError(f"file grew while hashing: {path}")
                    h.update(chunk)
                if actual!=entry.size: raise ValueError(f"file size mismatch for {path}: listing {entry.size}, streamed {actual}")
                out[path]=FileFingerprint(path,entry.type,actual,h.hexdigest(),False,_entry_mode(entry))
        relisted={}
        for current in visited:
            for entry in await self.client.machine.fs.list(branch.machine,current):
                path=_entry_path(current,entry)
                if path in relisted: raise ValueError(f"duplicate snapshot path: {path}")
                relisted[path]=entry
        if set(relisted) != set(listed):
            raise ValueError("snapshot tree changed while reading (TOCTOU swap refused; snapshot again)")
        for path, entry in listed.items():
            _check_entry_unchanged(path, entry, relisted[path])
        return out

    async def diff(self, left: Branch, right: Branch,
                   root: str = "/workspace", **snapshot_kw) -> FsDiff:
        left_snap, right_snap = await asyncio.gather(
            self.snapshot(left, root, **snapshot_kw),
            self.snapshot(right, root, **snapshot_kw))
        return compute_diff(left.name, left_snap, right.name, right_snap, root)

    async def review(self, left: Branch, right: Branch,
                     root: str = "/workspace", **snapshot_kw) -> Review:
        if left is right or getattr(left, "name", None) == getattr(right, "name", object()):
            raise ValueError(
                "review reference and candidate are the same branch; "
                "a self-review binds nothing")
        snapshot_kw.pop("wake", None)
        _validate_snapshot_kw(snapshot_kw)
        _validate_snapshot_args(root, ())
        left_snap, right_snap = await asyncio.gather(
            self.snapshot(left, root,
                          wake=left.state != "hibernated", **snapshot_kw),
            self.snapshot(right, root,
                          wake=right.state != "hibernated", **snapshot_kw))
        _assert_reviewable(left_snap, right_snap)
        diff = compute_diff(left.name, left_snap, right.name, right_snap,
                            root)
        return Review(left=left.name, right=right.name, root=root,
                      diff=diff.to_dict(),
                      digest=_review_digest(left.name, right.name, root,
                                            left_snap, right_snap),
                      snapshot_kw=tuple(sorted(snapshot_kw.items())))

    async def keep_approved(self, winner: Branch, review: Review, *,
                            approved_by: str, **snapshot_kw) -> Branch:
        # TOCTOU guard, async mirror: freeze before re-verify, stay
        # hibernated through the keep (see sync keep_approved).
        _check_approval(winner, review, approved_by)
        left = self.branches.get(review.left)
        if left is None:
            raise RuntimeError(
                f"reference branch {review.left!r} is gone; cannot "
                "re-verify the review, refusing to keep")
        await self.hibernate(winner)
        fresh = await self.review(left, winner, root=review.root,
                                  **(snapshot_kw or dict(review.snapshot_kw)))
        if fresh.digest != review.digest:
            raise RuntimeError(
                f"branch {winner.name!r} changed since review; "
                "approval invalidated, review again before keeping")
        return await self.keep_winner(winner)

    async def discard(self, branch: Branch, *, force: bool = False) -> bool:
        if not self._claim_discard(branch, force):
            return False
        try:
            try:
                await self.wake(branch)
            except Exception:
                pass
            try:
                await self.client.machine.stop(branch.machine, force=True,
                                               wait=True)
            except Exception:
                pass
            await self.client.machine.remove(branch.machine, disks="boot")
            with self._reg_lock:
                if self.branches.get(branch.name) is branch:
                    del self.branches[branch.name]
            if branch.own_network and branch.network_id:
                try: await self.client.network.remove(branch.network_id)
                except Exception: pass
            self._emit("branch.discarded", branch.name, egress=branch.egress)
            return True
        finally:
            with self._reg_lock:
                self._discarding.discard(branch.name)

    async def reap_expired(self, now: float | None = None) -> list[str]:
        # now=inf would reap (force-discard) every branch.
        now = _finite_now(self.clock() if now is None else now)
        reaped = []
        for branch in list(self.branches.values()):
            if branch.expired(now) and await self.discard(branch, force=True):
                reaped.append(branch.name)
        return reaped

    async def keep_winner(self, winner: Branch) -> Branch:
        if not isinstance(getattr(winner, "name", None), str) \
                or self.branches.get(winner.name) is not winner:
            raise ValueError(f"winner {winner.name!r} is not a live branch")
        if winner.verified is not True:
            raise RuntimeError(f"winner {winner.name!r} is unverified; refusing to discard other branches")
        losers = [b for b in self.branches.values() if b is not winner]
        results = await asyncio.gather(
            *(self.discard(b) for b in losers), return_exceptions=True)
        errors = [f"{b.name}: {r}" for b, r in zip(losers, results)
                  if isinstance(r, BaseException)]
        if errors:
            raise RuntimeError("keep_winner could not discard: "
                               + "; ".join(errors))
        winner.expires_at = None
        return winner

    async def rollback(self, point: Point, *, name: str = "rollback",
                       egress="off", allow=None, ttl: float | None = None,
                       replace: Branch | None = None) -> Branch:
        fresh = (await self.fork(point, 1, prefix=_rollback_prefix(name),
                                 egress=egress, allow=allow, ttl=ttl))[0]
        if replace is not None and replace is not fresh:
            try:
                await self.discard(replace, force=True)
            except BaseException:
                try:
                    await self.discard(fresh, force=True)
                except Exception:
                    pass
                raise
            _adopt_replaced(fresh, replace, name, ttl)
            if name == replace.name and fresh.name != name:
                with self._reg_lock:
                    # A concurrent fork may have taken the freed
                    # name; never overwrite its registry entry
                    # (that leaks its machine). Keep the unique
                    # fork name instead.
                    if name not in self.branches \
                            and self.branches.get(fresh.name) is fresh:
                        del self.branches[fresh.name]
                        fresh.name = name
                        self.branches[name] = fresh
        return fresh
