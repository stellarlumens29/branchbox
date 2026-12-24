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
import ipaddress
import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

from virtax import GiB
from virtax.models import ExecResult, Machine, Point

Clock = Callable[[], float]

EGRESS_PRESETS = ("off", "allowlist", "open")


class BranchExpired(TimeoutError):
    """Raised when running in a branch whose TTL has elapsed."""


def _validate_allow_entry(entry) -> dict:
    """One allowlist entry -> egress rule dict for virtax.convert.egress_in.

    Accepts "203.0.113.0/24", ("203.0.113.0/24", [443, (8000, 8100)]),
    or {"to": cidr, "ports": [...], "protocol": "tcp"}.
    Default ports: [443] (https out, nothing else).
    """
    if isinstance(entry, str):
        to, ports, protocol = entry, [443], None
    elif isinstance(entry, (tuple, list)) and len(entry) == 2:
        to, ports, protocol = entry[0], list(entry[1]), None
    elif isinstance(entry, dict):
        to = entry.get("to")
        ports = list(entry.get("ports") or [443])
        protocol = entry.get("protocol")
        if entry.get("action", "allow") != "allow":
            raise ValueError("allowlist preset only takes allow rules; "
                             "pass a raw rule list for deny rules")
    else:
        raise ValueError(f"bad allowlist entry: {entry!r}")
    try:
        network = ipaddress.ip_network(str(to), strict=False)
    except ValueError as exc:
        raise ValueError(f"allowlist entry is not a CIDR range: {to!r}") from exc
    if network.prefixlen == 0:
        # 0.0.0.0/0 or ::/0 in an "allowlist" is open egress wearing a
        # costume -- exactly the bypass a poisoned agent needs. Refuse
        # it here; callers who truly want everything out must say
        # egress="open" out loud.
        raise ValueError(
            f"allowlist entry {to!r} covers every address; an allowlist "
            "must name specific ranges (use egress='open' if you really "
            "mean everything out)")
    # Canonicalise host bits away (203.0.113.10/24 -> 203.0.113.0/24) so
    # the wire rule is exactly the range that was validated.
    to = str(network)
    wire_ports = []
    for port in ports:
        if isinstance(port, (tuple, list)):
            lo, hi = int(port[0]), int(port[1])
            if not (1 <= lo <= hi <= 65535):
                raise ValueError(f"bad port range: {port!r}")
            wire_ports.append({"from": lo, "to": hi})
        else:
            port = int(port)
            if not (1 <= port <= 65535):
                raise ValueError(f"bad port: {port!r}")
            wire_ports.append(port)
    if protocol is not None and protocol not in ("tcp", "udp"):
        raise ValueError(f"bad protocol: {protocol!r} (tcp or udp)")
    rule = {"action": "allow", "to": str(to), "ports": wire_ports}
    if protocol:
        rule["protocol"] = protocol
    return rule


def normalize_egress(egress="off", allow: Iterable | None = None):
    """(label, value) for a per-branch egress preset.

    "off" -> False (nothing out), "open" -> True (everything out),
    "allowlist" -> allow rules only (requires ``allow=`` CIDR entries).
    Raw bool / raw rule list pass through for backwards compatibility.
    """
    if isinstance(egress, bool):
        return ("open" if egress else "off"), egress
    if isinstance(egress, (list, tuple)):
        rules = list(egress)
        for rule in rules:
            # Raw rules pass through for deny rules and shapes the
            # presets do not cover -- but a raw ALLOW catch-all is the
            # same open-egress costume the allowlist validator refuses,
            # so it is refused here too. Deny catch-alls stay legal.
            if isinstance(rule, dict) \
                    and rule.get("action", "allow") == "allow":
                try:
                    net = ipaddress.ip_network(str(rule.get("to", "")),
                                               strict=False)
                except ValueError:
                    continue        # virtax will reject it downstream
                if net.prefixlen == 0:
                    raise ValueError(
                        f"raw egress rule {rule!r} allows every "
                        "address; use egress='open' if you really mean "
                        "everything out")
        return "custom", rules
    if egress == "off":
        return "off", False
    if egress == "open":
        return "open", True
    if egress == "allowlist":
        entries = list(allow or [])
        if not entries:
            raise ValueError("egress='allowlist' needs allow=[cidr, ...]")
        # Measured on a real virtax cluster (boxd nested VM, 24 Dec
        # 2026): allow rules alone do NOT close the rest — the
        # allowlist branch reached non-allowlisted hosts too. The
        # preset must end with explicit deny catch-alls so only the
        # named ranges/ports leave the branch.
        rules = [_validate_allow_entry(e) for e in entries]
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

    def expired(self, now: float) -> bool:
        return self.expires_at is not None and now >= self.expires_at

    def ttl_left(self, now: float) -> float | None:
        if self.expires_at is None:
            return None
        return max(0.0, self.expires_at - now)


@dataclass(frozen=True)
class FileFingerprint:
    path: str
    type: str = "file"
    size: int = 0
    sha256: str | None = None
    truncated: bool = False      # too large to hash; size-only comparison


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
        return not (self.added or self.removed or self.changed)

    def to_dict(self) -> dict:
        return {"root": self.root, "left": self.left, "right": self.right,
                "added": self.added, "removed": self.removed,
                "changed": self.changed, "unknown": self.unknown,
                "unchanged": self.unchanged, "identical": self.identical}

    def summary(self) -> str:
        return (f"diff {self.left} -> {self.right} under {self.root}: "
                f"+{len(self.added)} -{len(self.removed)} "
                f"~{len(self.changed)} ={self.unchanged}")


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


def _review_digest(left_name, right_name, root, left_snap, right_snap) -> str:
    def rows(snap):
        return sorted(
            [path, fp.type, fp.size, fp.sha256, fp.truncated]
            for path, fp in snap.items())
    payload = json.dumps(
        {"left": left_name, "right": right_name, "root": root,
         "left_files": rows(left_snap), "right_files": rows(right_snap)},
        sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def _check_approval(winner, review, approved_by) -> None:
    if not isinstance(approved_by, str) or not approved_by.strip():
        raise ValueError("keep_approved needs a named human approver "
                         "(approved_by=...); anonymous approval is not "
                         "a gate")
    if review.right != winner.name:
        raise ValueError(
            f"review covers branch {review.right!r}, not "
            f"{winner.name!r}; refusing to keep an unreviewed branch")

def _entry_path(root: str, entry) -> str:
    path = entry.path or entry.name
    if path.startswith("/"):
        return path
    return root.rstrip("/") + "/" + path


class _Base:
    """Shared bookkeeping for sync and async Branchbox."""

    clock: Clock
    branches: dict[str, Branch]
    default_ttl: float | None

    def _unique_name(self, wanted: str) -> str:
        if wanted not in self.branches:
            return wanted
        n = 2
        while f"{wanted}-{n}" in self.branches:
            n += 1
        return f"{wanted}-{n}"

    def _register(self, name, machine, point, egress_label, ttl) -> Branch:
        now = self.clock()
        ttl = self.default_ttl if ttl is None else ttl
        branch = Branch(name=name, machine=machine, point=point,
                        egress=egress_label, created_at=now,
                        expires_at=None if ttl is None else now + ttl)
        self.branches[name] = branch
        return branch

    def _check_live(self, branch: Branch) -> None:
        if branch.expired(self.clock()):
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
        return result

    def get(self, name: str) -> Branch:
        try:
            return self.branches[name]
        except KeyError:
            raise KeyError(f"no branch {name!r}; have {sorted(self.branches)}") \
                from None

    def meter(self) -> dict:
        """Per-branch local metering (not cluster billing)."""
        now = self.clock()
        return {name: {"execs": b.execs, "input_bytes": b.input_bytes,
                       "output_bytes": b.output_bytes,
                       "wall_seconds": round(b.wall_seconds, 3),
                       "egress": b.egress, "machine": b.machine.id,
                       "point": b.point.id,
                       "ttl_left": (None if b.ttl_left(now) is None
                                    else round(b.ttl_left(now), 3)),
                       "last_code": None if b.last is None else b.last.code}
                for name, b in self.branches.items()}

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


@dataclass
class Branchbox(_Base):
    client: object                      # virtax.Client
    network: object = None              # virtax Network, created lazily
    branches: dict[str, Branch] = field(default_factory=dict)
    clock: Clock = time.monotonic       # injectable for TTL tests
    default_ttl: float | None = None    # seconds; None = branches live on

    # -- setup -----------------------------------------------------------
    def ensure_network(self, name: str = "branchbox"):
        if self.network is None:
            self.network = self.client.network.create(name=name)
        return self.network

    def sandbox(self, image_ref: str, *, name: str = "sandbox",
                cpus: int = 2, memory: int = GiB(2), egress="off",
                allow=None, command=None, args=None) -> Machine:
        """Fresh OCI sandbox on its own network, egress off by default."""
        label, value = normalize_egress(egress, allow)
        network = self.ensure_network()
        image = self.client.image.oci(image_ref)
        return self.client.machine.create(
            from_=image, name=name, cpus=cpus, memory=memory,
            command=command, args=args,
            devices=[self.client.machine.net(network, egress=value)],
            wait=True, timeout=120)

    def checkpoint(self, machine, *, name: str = "checkpoint") -> Point:
        return self.client.machine.capture(machine, name=name, wait=True)

    # -- branches ----------------------------------------------------------
    def fork(self, point: Point, count: int, *, prefix: str = "branch",
             egress="off", allow=None, ttl: float | None = None,
             egresses: Sequence | None = None) -> list[Branch]:
        """N machines carrying on from one point, each with its own copied
        boot disk (image.point) and its own net. ``egresses`` optionally
        gives a per-branch preset list (same length as count); ``allow``
        feeds any allowlist preset. Partial failure discards the branches
        already made, so a failed fork leaks nothing."""
        if count < 1:
            raise ValueError("fork count must be >= 1")
        if egresses is not None and len(egresses) != count:
            raise ValueError("egresses must have one preset per branch")
        presets = [normalize_egress(e, allow)
                   for e in (egresses or [egress] * count)]
        network = self.ensure_network()
        names = []
        for i in range(count):
            wanted = f"{prefix}-{i}"
            name = wanted
            n = 2
            while name in self.branches or name in names:
                name = f"{wanted}-{n}"
                n += 1
            names.append(name)
        made: list[Branch] = []
        try:
            for name, (label, value) in zip(names, presets):
                image = self.client.image.point(point)
                machine = self.client.machine.create(
                    from_=image, name=name,
                    devices=[self.client.machine.net(network, egress=value)],
                    wait=True, timeout=120)
                made.append(self._register(name, machine, point, label, ttl))
        except BaseException:
            for branch in made:
                try:
                    self.discard(branch)
                except Exception:
                    pass        # best effort; original error wins
            raise
        return made

    def set_egress(self, branch: Branch, egress, *, allow=None) -> Branch:
        """Change a live branch's egress preset on its main net device."""
        label, value = normalize_egress(egress, allow)
        self.client.machine.set_egress(branch.machine, "main", value)
        branch.egress = label
        return branch

    def run(self, branch: Branch, command, **exec_kw) -> ExecResult:
        self._check_live(branch)
        started = self.clock()
        result = self.client.machine.exec(branch.machine, command, **exec_kw)
        return self._record(branch, result, started, exec_kw)

    def run_all(self, branches, commands, *, parallel: bool = False,
                max_workers: int | None = None, **exec_kw) -> list[ExecResult]:
        """One command per branch, results in branch order. Sequential by
        default (transport thread-safety is the caller's call); pass
        parallel=True for a thread fan-out, or use AsyncBranchbox."""
        pairs = list(zip(branches, commands, strict=True))
        if not parallel:
            return [self.run(b, c, **exec_kw) for b, c in pairs]
        with ThreadPoolExecutor(max_workers=max_workers or len(pairs)) as pool:
            return list(pool.map(lambda p: self.run(p[0], p[1], **exec_kw),
                                 pairs))

    # -- filesystem diff ---------------------------------------------------
    def snapshot(self, branch: Branch, root: str = "/workspace", *,
                 max_files: int = 1000,
                 max_file_bytes: int = 1024 * 1024) -> dict[str, FileFingerprint]:
        """Recursive fingerprint of a branch filesystem under ``root`` via
        machine.fs list/read. Files over ``max_file_bytes`` are size-only
        (truncated=True); symlinks are recorded, never followed."""
        out: dict[str, FileFingerprint] = {}
        stack = [root]
        while stack:
            current = stack.pop()
            for entry in self.client.machine.fs.list(branch.machine, current):
                path = _entry_path(current, entry)
                if entry.is_dir:
                    stack.append(path)
                    continue
                if len(out) >= max_files:
                    raise ValueError(f"snapshot over max_files={max_files} "
                                     f"under {root}; narrow the root")
                if entry.is_symlink:
                    target = entry.symlink or ""
                    out[path] = FileFingerprint(
                        path, "symlink", len(target),
                        hashlib.sha256(target.encode()).hexdigest())
                elif entry.size > max_file_bytes:
                    out[path] = FileFingerprint(path, entry.type, entry.size,
                                                None, truncated=True)
                else:
                    data = self.client.machine.fs.read(branch.machine, path)
                    out[path] = FileFingerprint(
                        path, entry.type, len(data),
                        hashlib.sha256(data).hexdigest())
        return out

    def diff(self, left: Branch, right: Branch, root: str = "/workspace",
             **snapshot_kw) -> FsDiff:
        return compute_diff(left.name, self.snapshot(left, root, **snapshot_kw),
                            right.name, self.snapshot(right, root, **snapshot_kw),
                            root)

    def review(self, left: Branch, right: Branch,
               root: str = "/workspace", **snapshot_kw) -> Review:
        """Diff ``right`` against reference ``left`` and bind the exact
        fingerprints into a Review a human can approve."""
        left_snap = self.snapshot(left, root, **snapshot_kw)
        right_snap = self.snapshot(right, root, **snapshot_kw)
        diff = compute_diff(left.name, left_snap, right.name, right_snap,
                            root)
        return Review(left=left.name, right=right.name, root=root,
                      diff=diff.to_dict(),
                      digest=_review_digest(left.name, right.name, root,
                                            left_snap, right_snap))

    def keep_approved(self, winner: Branch, review: Review, *,
                      approved_by: str) -> Branch:
        """keep_winner behind a human gate: the branch kept must be the
        branch reviewed, unchanged since review, approved by a named
        human. This is the prompt-injection containment gate -- an agent
        that modifies its branch after review cannot inherit the
        approval."""
        _check_approval(winner, review, approved_by)
        left = self.branches.get(review.left)
        if left is None:
            raise RuntimeError(
                f"reference branch {review.left!r} is gone; cannot "
                "re-verify the review, refusing to keep")
        fresh = self.review(left, winner, root=review.root)
        if fresh.digest != review.digest:
            raise RuntimeError(
                f"branch {winner.name!r} changed since review "
                f"(digest {review.digest[:12]}... -> "
                f"{fresh.digest[:12]}...); approval invalidated, "
                "review again before keeping")
        return self.keep_winner(winner)

    # -- lifecycle -----------------------------------------------------------
    def discard(self, branch: Branch) -> bool:
        """Remove a branch machine + boot disk. Idempotent: discarding an
        already-discarded branch is a no-op returning False."""
        if self.branches.get(branch.name) is not branch:
            return False
        try:
            self.client.machine.stop(branch.machine, force=True, wait=True)
        except Exception:
            pass  # already stopped; remove below is the real test
        self.client.machine.remove(branch.machine, disks="boot")
        del self.branches[branch.name]
        return True

    def reap_expired(self, now: float | None = None) -> list[str]:
        """Discard every branch whose TTL elapsed; returns their names."""
        now = self.clock() if now is None else now
        reaped = []
        for branch in list(self.branches.values()):
            if branch.expired(now) and self.discard(branch):
                reaped.append(branch.name)
        return reaped

    def keep_winner(self, winner: Branch) -> Branch:
        """Discard every other branch; the winner stays and its TTL is
        cleared (kept means kept). All discards are attempted even if one
        fails; failures are reported together and those branches stay
        registered so the caller can retry."""
        if self.branches.get(winner.name) is not winner:
            raise ValueError(f"winner {winner.name!r} is not a live branch")
        errors = []
        for branch in list(self.branches.values()):
            if branch is winner:
                continue
            try:
                self.discard(branch)
            except Exception as exc:            # keep going, report all
                errors.append(f"{branch.name}: {exc}")
        winner.expires_at = None
        if errors:
            raise RuntimeError("keep_winner could not discard: "
                               + "; ".join(errors))
        return winner

    def rollback(self, point: Point, *, name: str = "rollback",
                 egress="off", allow=None, ttl: float | None = None,
                 replace: Branch | None = None) -> Branch:
        """Start again from the point. With ``replace``, the old branch is
        discarded only after the new one is running, so a failed rollback
        leaves the old branch untouched."""
        fresh = self.fork(point, 1, prefix=name, egress=egress,
                          allow=allow, ttl=ttl)[0]
        if replace is not None and replace is not fresh:
            self.discard(replace)
        return fresh


@dataclass
class AsyncBranchbox(_Base):
    client: object                      # virtax.AsyncClient
    network: object = None
    branches: dict[str, Branch] = field(default_factory=dict)
    clock: Clock = time.monotonic
    default_ttl: float | None = None

    async def ensure_network(self, name: str = "branchbox"):
        if self.network is None:
            self.network = await self.client.network.create(name=name)
        return self.network

    async def sandbox(self, image_ref: str, *, name: str = "sandbox",
                      cpus: int = 2, memory: int = GiB(2), egress="off",
                      allow=None, command=None, args=None) -> Machine:
        label, value = normalize_egress(egress, allow)
        network = await self.ensure_network()
        image = await self.client.image.oci(image_ref)
        return await self.client.machine.create(
            from_=image, name=name, cpus=cpus, memory=memory,
            command=command, args=args,
            devices=[self.client.machine.net(network, egress=value)],
            wait=True, timeout=120)

    async def checkpoint(self, machine, *, name: str = "checkpoint") -> Point:
        return await self.client.machine.capture(machine, name=name, wait=True)

    async def fork(self, point: Point, count: int, *, prefix: str = "branch",
                   egress="off", allow=None, ttl: float | None = None,
                   egresses: Sequence | None = None) -> list[Branch]:
        """Concurrent fork: all branch machines are created in parallel.
        Partial failure discards the branches that did come up."""
        if count < 1:
            raise ValueError("fork count must be >= 1")
        if egresses is not None and len(egresses) != count:
            raise ValueError("egresses must have one preset per branch")
        presets = [normalize_egress(e, allow)
                   for e in (egresses or [egress] * count)]
        network = await self.ensure_network()
        names = []
        for i in range(count):
            wanted = f"{prefix}-{i}"
            name, n = wanted, 2
            while name in self.branches or name in names:
                name = f"{wanted}-{n}"
                n += 1
            names.append(name)

        async def make(name, label, value):
            image = await self.client.image.point(point)
            machine = await self.client.machine.create(
                from_=image, name=name,
                devices=[self.client.machine.net(network, egress=value)],
                wait=True, timeout=120)
            return self._register(name, machine, point, label, ttl)

        results = await asyncio.gather(
            *(make(n, label, value) for n, (label, value)
              in zip(names, presets)),
            return_exceptions=True)
        made = [r for r in results if isinstance(r, Branch)]
        errors = [r for r in results if isinstance(r, BaseException)]
        if errors:
            for branch in made:
                try:
                    await self.discard(branch)
                except Exception:
                    pass
            raise errors[0]
        # gather preserves input order; made is already in branch order
        return made

    async def set_egress(self, branch: Branch, egress, *, allow=None) -> Branch:
        label, value = normalize_egress(egress, allow)
        await self.client.machine.set_egress(branch.machine, "main", value)
        branch.egress = label
        return branch

    async def run(self, branch: Branch, command, **exec_kw) -> ExecResult:
        self._check_live(branch)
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
        pairs = list(zip(branches, commands, strict=True))
        return await asyncio.gather(
            *(self.run(b, c, **exec_kw) for b, c in pairs),
            return_exceptions=return_exceptions)

    async def snapshot(self, branch: Branch, root: str = "/workspace", *,
                       max_files: int = 1000,
                       max_file_bytes: int = 1024 * 1024
                       ) -> dict[str, FileFingerprint]:
        out: dict[str, FileFingerprint] = {}
        pending_reads: list[tuple[str, str, int]] = []   # path, type, size
        stack = [root]
        while stack:
            current = stack.pop()
            entries = await self.client.machine.fs.list(branch.machine, current)
            for entry in entries:
                path = _entry_path(current, entry)
                if entry.is_dir:
                    stack.append(path)
                elif entry.is_symlink:
                    target = entry.symlink or ""
                    out[path] = FileFingerprint(
                        path, "symlink", len(target),
                        hashlib.sha256(target.encode()).hexdigest())
                elif entry.size > max_file_bytes:
                    out[path] = FileFingerprint(path, entry.type, entry.size,
                                                None, truncated=True)
                else:
                    pending_reads.append((path, entry.type, entry.size))
            if len(out) + len(pending_reads) > max_files:
                raise ValueError(f"snapshot over max_files={max_files} "
                                 f"under {root}; narrow the root")
        datas = await asyncio.gather(*(
            self.client.machine.fs.read(branch.machine, path)
            for path, _, _ in pending_reads))
        for (path, type_, _size), data in zip(pending_reads, datas):
            out[path] = FileFingerprint(
                path, type_, len(data), hashlib.sha256(data).hexdigest())
        return out

    async def diff(self, left: Branch, right: Branch,
                   root: str = "/workspace", **snapshot_kw) -> FsDiff:
        left_snap, right_snap = await asyncio.gather(
            self.snapshot(left, root, **snapshot_kw),
            self.snapshot(right, root, **snapshot_kw))
        return compute_diff(left.name, left_snap, right.name, right_snap, root)

    async def review(self, left: Branch, right: Branch,
                     root: str = "/workspace", **snapshot_kw) -> Review:
        left_snap, right_snap = await asyncio.gather(
            self.snapshot(left, root, **snapshot_kw),
            self.snapshot(right, root, **snapshot_kw))
        diff = compute_diff(left.name, left_snap, right.name, right_snap,
                            root)
        return Review(left=left.name, right=right.name, root=root,
                      diff=diff.to_dict(),
                      digest=_review_digest(left.name, right.name, root,
                                            left_snap, right_snap))

    async def keep_approved(self, winner: Branch, review: Review, *,
                            approved_by: str) -> Branch:
        _check_approval(winner, review, approved_by)
        left = self.branches.get(review.left)
        if left is None:
            raise RuntimeError(
                f"reference branch {review.left!r} is gone; cannot "
                "re-verify the review, refusing to keep")
        fresh = await self.review(left, winner, root=review.root)
        if fresh.digest != review.digest:
            raise RuntimeError(
                f"branch {winner.name!r} changed since review; "
                "approval invalidated, review again before keeping")
        return await self.keep_winner(winner)

    async def discard(self, branch: Branch) -> bool:
        if self.branches.get(branch.name) is not branch:
            return False
        try:
            await self.client.machine.stop(branch.machine, force=True,
                                           wait=True)
        except Exception:
            pass
        await self.client.machine.remove(branch.machine, disks="boot")
        del self.branches[branch.name]
        return True

    async def reap_expired(self, now: float | None = None) -> list[str]:
        now = self.clock() if now is None else now
        reaped = []
        for branch in list(self.branches.values()):
            if branch.expired(now) and await self.discard(branch):
                reaped.append(branch.name)
        return reaped

    async def keep_winner(self, winner: Branch) -> Branch:
        if self.branches.get(winner.name) is not winner:
            raise ValueError(f"winner {winner.name!r} is not a live branch")
        losers = [b for b in self.branches.values() if b is not winner]
        results = await asyncio.gather(
            *(self.discard(b) for b in losers), return_exceptions=True)
        winner.expires_at = None
        errors = [f"{b.name}: {r}" for b, r in zip(losers, results)
                  if isinstance(r, BaseException)]
        if errors:
            raise RuntimeError("keep_winner could not discard: "
                               + "; ".join(errors))
        return winner

    async def rollback(self, point: Point, *, name: str = "rollback",
                       egress="off", allow=None, ttl: float | None = None,
                       replace: Branch | None = None) -> Branch:
        fresh = (await self.fork(point, 1, prefix=name, egress=egress,
                                 allow=allow, ttl=ttl))[0]
        if replace is not None and replace is not fresh:
            await self.discard(replace)
        return fresh
