"""branchbox CLI.

Subcommands:
  demo    full fork story in one process (sandbox -> checkpoint -> fork ->
          run_all -> diff -> meter -> keep winner)
  branch  create sandbox + checkpoint + N branches, save a state file
  run     run a command in one branch (or all) from a state file
  diff    filesystem diff between two branches from a state file
  keep    keep one winner branch, discard the rest, update the state file
  review  diff + digest a candidate; --hold hibernates it while deciding
  keep-approved  keep a reviewed candidate by digest + named approver
  hibernate/wake/discard/rollback  branch lifecycle from a state file
  meter   print the local metering summary from a state file
  doctor  offline self-check (no network/credentials/cluster); --json

``--fake`` runs against the in-memory fake control plane in
``virtax.testing``. It is a test double, clearly labelled on every run --
NOT a virtax cluster. Fake state is persisted inside the state file so the
subcommands can be chained across processes. Without ``--fake`` the CLI
talks to a real cluster via ``VIRTAX_API`` / ``VIRTAX_API_KEY``.
"""
from __future__ import annotations

import argparse
import base64
import itertools
import json
import math
import re
import os
import shlex
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

FAKE_BANNER = ("FAKE MODE: in-memory fake control plane (virtax.testing), "
               "NOT a virtax cluster")
REAL_BANNER = "REAL CLUSTER MODE: talking to VIRTAX_API"
DEFAULT_IMAGE = "docker.io/library/python:3.12-slim"
DEFAULT_ROOT = "/tmp/branchbox-demo"


# -- state file ------------------------------------------------------------

def _dump_fake(control) -> dict:
    return {
        "networks": control.networks, "disks": control.disks,
        "points": control.points, "machines": control.machines,
        "files": {mid: {path: base64.b64encode(data).decode()
                        for path, data in files.items()}
                  for mid, files in control.files.items()},
        "dirs": {mid: sorted(dirs) for mid, dirs in control.dirs.items()},
        "point_files": {pid: {path: base64.b64encode(data).decode()
                              for path, data in files.items()}
                        for pid, files in control.point_files.items()},
        "point_dirs": {pid: sorted(dirs)
                       for pid, dirs in control.point_dirs.items()},
    }


_MAX_STATE_BYTES = 64 * 1024 * 1024
_MAX_STATE_BRANCHES = 1024
_ID_RE = re.compile(r"[^\s\x00-\x1f\x7f]{1,256}\Z")
_MARKER_RE = re.compile(r"[0-9a-f]{64}\Z")


def _bad_state(path, what):
    raise SystemExit(f"state file {path} {what}")


def _load_fake(control, saved: dict) -> None:
    """Restore fake control tables with bounds: a state file is
    input, not truth -- unbounded tables/base64 are a memory DoS
    and non-dict rows crash later commands mid-mutation."""
    if not isinstance(saved, dict):
        raise SystemExit("state file fake_control is malformed")
    tables = ("networks", "disks", "points", "machines",
              "files", "dirs", "point_files", "point_dirs")
    if set(saved) - set(tables):
        raise SystemExit("state file fake_control has unknown tables")
    for table in tables:
        value = saved.get(table)
        if value is not None and (not isinstance(value, dict)
                                  or len(value) > 10000):
            raise SystemExit(f"state file fake_control.{table} is malformed")
        for key in value or {}:
            if not isinstance(key, str) or not _ID_RE.match(key):
                raise SystemExit(
                    f"state file fake_control.{table} has a bad id")
    for table in ("networks", "disks", "points", "machines"):
        for row in (saved.get(table) or {}).values():
            if not isinstance(row, dict):
                raise SystemExit(
                    f"state file fake_control.{table} is malformed")
    total_bytes = 0
    decoded = {}
    for table in ("files", "point_files"):
        decoded[table] = {}
        for mid, files in (saved.get(table) or {}).items():
            if not isinstance(files, dict) or len(files) > 10000:
                raise SystemExit(
                    f"state file fake_control.{table} is malformed")
            out = {}
            for fpath, data in files.items():
                if not isinstance(fpath, str) or len(fpath) > 4096 \
                        or not isinstance(data, str):
                    raise SystemExit(
                        f"state file fake_control.{table} is malformed")
                total_bytes += len(data) * 3 // 4
                if total_bytes > _MAX_STATE_BYTES:
                    raise SystemExit(
                        "state file fake_control files too large")
                try:
                    out[fpath] = base64.b64decode(data, validate=True)
                except Exception:
                    raise SystemExit(
                        f"state file fake_control.{table} is malformed")
            decoded[table][mid] = out
    for table in ("dirs", "point_dirs"):
        for _mid, dirs in (saved.get(table) or {}).items():
            if not isinstance(dirs, list) or len(dirs) > 10000 \
                    or not all(isinstance(v, str) and len(v) <= 4096
                               for v in dirs):
                raise SystemExit(
                    f"state file fake_control.{table} is malformed")
    control.networks = saved.get("networks") or {}
    control.disks = saved.get("disks") or {}
    control.points = saved.get("points") or {}
    control.machines = saved.get("machines") or {}
    control.files = decoded["files"]
    control.dirs = {mid: set(dirs)
                    for mid, dirs in (saved.get("dirs") or {}).items()}
    control.point_files = decoded["point_files"]
    control.point_dirs = {pid: set(dirs) for pid, dirs
                          in (saved.get("point_dirs") or {}).items()}
    highest = 0
    for table in (control.networks, control.disks, control.points,
                  control.machines):
        for key in table:
            suffix = key.rsplit("_", 1)[-1]
            if suffix.isdigit() and len(suffix) <= 18:
                highest = max(highest, int(suffix))
    control._ids = itertools.count(highest + 1)


def _save_state(path: str, box, *, fake: bool, control=None,
                sandbox_id=None, point_id=None) -> None:
    state = {
        "version": 1, "fake": fake,
        "network_id": getattr(box.network, "id", None),
        "sandbox_id": sandbox_id, "point_id": point_id,
        "branches": {name: {
            "machine_id": b.machine.id, "point_id": b.point.id,
            "egress": b.egress, "created_at": b.created_at,
            "expires_at": b.expires_at, "execs": b.execs,
            "input_bytes": b.input_bytes, "output_bytes": b.output_bytes,
            "wall_seconds": b.wall_seconds, "verified": b.verified,
            "marker_sha256": b.marker_sha256, "parent": b.parent,
            "state": b.state, "last_activity": b.last_activity,
            "timeline": b.timeline if isinstance(b.timeline, list) else [],
            "egress_value": b.egress_value
            if isinstance(b.egress_value, (bool, list)) else None,
            "network_name": b.network_name, "network_id": b.network_id,
            "own_network": bool(b.own_network)}
            for name, b in box.branches.items()},
        "fake_control": _dump_fake(control) if fake and control else None,
    }
    # State can carry fake-mode file contents (base64) and machine ids:
    # write atomically with owner-only permissions, never follow a
    # pre-planted symlink at the target path.
    # Refuse to write a state file our own loader would reject as
    # too large (fake-mode file contents can grow it past the cap).
    try:
        encoded = json.dumps(state, indent=2, allow_nan=False) + "\n"
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError(
            "state is not JSON-serialisable (non-finite number or "
            "lone surrogate); refusing to write an unloadable file") from exc
    if len(encoded.encode()) > _MAX_STATE_BYTES:
        raise ValueError(
            f"state would exceed {_MAX_STATE_BYTES} bytes; refusing "
            "to write a file the loader rejects")
    target = Path(path)
    fd, tmp = tempfile.mkstemp(dir=str(target.parent or "."), prefix=".branchbox-state-")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())  # rename alone is not durability
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
        try:  # persist the rename itself; best-effort on odd fs
            dir_fd = os.open(str(target.parent or "."), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise


def _open_box(fake: bool, state: dict | None = None):
    """(client, box, control) for fake or real mode, restoring state."""
    from virtax import connect
    from branchbox import Branch, Branchbox
    from virtax.models import Machine, Point

    control = None
    if fake:
        from virtax.testing import InMemoryControl
        control = InMemoryControl()
        if state and state.get("fake_control"):
            _load_fake(control, state["fake_control"])
        client = connect(transport=control)
    else:
        client = connect()      # VIRTAX_API / VIRTAX_API_KEY from env
    box = Branchbox(client, clock=time.time)
    if state:
        if state.get("network_id"):
            box.network = SimpleNamespace(id=state["network_id"])
        for name, saved in (state.get("branches") or {}).items():
            box.branches[name] = Branch(
                name=name, machine=Machine(id=saved["machine_id"]),
                point=Point(id=saved["point_id"]),
                egress=saved.get("egress", "off"),
                created_at=saved.get("created_at", 0.0),
                expires_at=saved.get("expires_at"),
                execs=saved.get("execs", 0),
                input_bytes=saved.get("input_bytes", 0),
                output_bytes=saved.get("output_bytes", 0),
                wall_seconds=saved.get("wall_seconds", 0.0),
                verified=bool(saved.get("verified")),
                marker_sha256=saved.get("marker_sha256"),
                parent=saved.get("parent"),
                state=saved.get("state", "running"),
                last_activity=saved.get("last_activity", 0.0),
                timeline=saved.get("timeline") or [],
                egress_value=saved.get("egress_value"),
                network_name=saved.get("network_name"),
                network_id=saved.get("network_id"),
                own_network=bool(saved.get("own_network")))
            if saved.get("marker_sha256"):
                box._markers[saved["point_id"]] = saved["marker_sha256"]
    return client, box, control


def _load_state(path: str, fake: bool) -> dict:
    """Strict state validation. The state file drives keep/discard/
    rollback against a real cluster, so it is treated as untrusted
    input: exact version/bool types (bool("false") is True), finite
    non-negative numbers (JSON NaN/Infinity refused), egress label
    consistent with the wire egress_value (a file claiming egress
    "off" while carrying open rules must not widen a rollback),
    marker hash shape, bounded sizes/counts throughout."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(_MAX_STATE_BYTES + 1)
    except FileNotFoundError:
        raise SystemExit(f"no state file {path}; run `branchbox branch` first")
    if len(raw) > _MAX_STATE_BYTES:
        _bad_state(path, "is too large")

    def _reject_constant(value):
        raise ValueError(f"non-finite number {value}")

    def _reject_duplicates(pairs):
        # {"fake": true, "fake": false} must not parse last-wins:
        # the state file drives keep/discard against a real
        # cluster, so ambiguous input is refused outright.
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate key {key!r}")
            obj[key] = value
        return obj

    try:
        state = json.loads(raw, parse_constant=_reject_constant,
                           object_pairs_hook=_reject_duplicates)
    except (ValueError, UnicodeDecodeError, RecursionError):
        # Deeply nested JSON hits the parser recursion limit: that
        # is a bad state file, not a traceback.
        _bad_state(path, "is not valid JSON")
    if not isinstance(state, dict):
        _bad_state(path, "is not a branchbox state file")
    if set(state) - {"version", "fake", "network_id", "sandbox_id",
                     "point_id", "branches", "fake_control"}:
        _bad_state(path, "has unknown fields")
    if state.get("version") != 1 or isinstance(state.get("version"), bool):
        _bad_state(path, "has an unsupported version")
    if not isinstance(state.get("fake"), bool):
        _bad_state(path, "has a non-boolean fake flag")
    if state["fake"] != fake:
        raise SystemExit(
            f"state file {path} was made with "
            f"{'--fake' if state['fake'] else 'a real cluster'}; "
            "pass matching flags")
    for field_name in ("network_id", "sandbox_id", "point_id"):
        value = state.get(field_name)
        if value is not None and (not isinstance(value, str)
                                  or not _ID_RE.match(value)):
            _bad_state(path, f"has a bad {field_name}")
    if fake and not isinstance(state.get("fake_control"), dict):
        _bad_state(path, "is missing fake_control")
    if not fake and state.get("fake_control") is not None:
        _bad_state(path, "carries fake_control in real mode")
    branches = state.get("branches")
    if not isinstance(branches, dict) \
            or len(branches) > _MAX_STATE_BRANCHES:
        _bad_state(path, "has a malformed branches table")
    branch_fields = {"machine_id", "point_id", "egress", "created_at",
                     "expires_at", "execs", "input_bytes",
                     "output_bytes", "wall_seconds", "verified",
                     "marker_sha256", "parent", "state",
                     "last_activity", "timeline", "egress_value",
                     "network_name", "network_id", "own_network"}
    for name, saved in branches.items():
        where = f"branch {name!r}"
        if not isinstance(name, str) or not 1 <= len(name) <= 200 \
                or any(ord(c) < 32 or ord(c) == 127
                       or 0xD800 <= ord(c) <= 0xDFFF for c in name):
            _bad_state(path, f"has a bad branch name {name!r}")
        if not isinstance(saved, dict) or set(saved) - branch_fields:
            _bad_state(path, f"has a malformed {where}")
        for field_name in ("machine_id", "point_id"):
            value = saved.get(field_name)
            if not isinstance(value, str) or not _ID_RE.match(value):
                _bad_state(path, f"{where} has a bad {field_name}")
        if saved.get("egress", "off") not in (
                "off", "allowlist", "open", "custom"):
            _bad_state(path, f"{where} has a bad egress label")
        if saved.get("state", "running") not in (
                "running", "hibernated"):
            _bad_state(path, f"{where} has a bad state")
        for field_name in ("verified", "own_network"):
            if field_name in saved \
                    and not isinstance(saved[field_name], bool):
                _bad_state(path, f"{where} has a non-boolean {field_name}")
        marker = saved.get("marker_sha256")
        if marker is not None and (not isinstance(marker, str)
                                   or not _MARKER_RE.match(marker)):
            _bad_state(path, f"{where} has a bad marker_sha256")
        for field_name in ("parent", "network_name", "network_id"):
            value = saved.get(field_name)
            if value is not None and (not isinstance(value, str)
                                      or len(value) > 256
                                      or any(ord(c) < 32 for c in value)):
                _bad_state(path, f"{where} has a bad {field_name}")
        for field_name in ("execs", "input_bytes", "output_bytes"):
            value = saved.get(field_name, 0)
            if isinstance(value, bool) or not isinstance(value, int) \
                    or not 0 <= value <= 10**18:
                _bad_state(path, f"{where} has a bad {field_name}")
        for field_name in ("created_at", "expires_at",
                           "wall_seconds", "last_activity"):
            value = saved.get(field_name)
            if value is None and field_name == "expires_at":
                continue
            if value is None:
                value = 0
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or (isinstance(value, int)
                        and not 0 <= value <= 253402300799) \
                    or (isinstance(value, float)
                        and (not math.isfinite(value) or value < 0)):
                _bad_state(path, f"{where} has a bad {field_name}")
        timeline = saved.get("timeline") or []
        if not isinstance(timeline, list) or len(timeline) > 10000:
            _bad_state(path, f"{where} has a bad timeline")
        for step in timeline:
            if not isinstance(step, dict) or set(step) - {
                    "label", "point", "code", "committed",
                    "rolled_back", "error"}:
                _bad_state(path, f"{where} has a bad timeline step")
            if "label" in step and (not isinstance(step["label"], str)
                                    or len(step["label"]) > 200
                                    or any(0xD800 <= ord(c) <= 0xDFFF
                                           for c in step["label"])):
                _bad_state(path, f"{where} has a bad timeline label")
            if "point" in step and (not isinstance(step["point"], str)
                                    or not _ID_RE.match(step["point"])):
                _bad_state(path, f"{where} has a bad timeline point")
            if "code" in step and step["code"] is not None and (
                    isinstance(step["code"], bool)
                    or not isinstance(step["code"], int)
                    or not -2**31 <= step["code"] <= 2**31):
                _bad_state(path, f"{where} has a bad timeline code")
            for field_name in ("committed", "rolled_back", "error"):
                if field_name in step and not isinstance(
                        step[field_name], bool):
                    _bad_state(
                        path, f"{where} has a bad timeline {field_name}")
    # Duplicate machine ids: two branch names pointing at one
    # machine means keep/discard of one removes the other's (the
    # winner's) machine. Same for a per-branch (own) network id
    # shared with another branch or the shared box network, and
    # for the sandbox id aliasing a branch machine. Shared point
    # ids are normal (forks of one point) and stay legal.
    machine_ids = [saved["machine_id"] for saved in branches.values()
                   if isinstance(saved, dict)]
    if len(set(machine_ids)) != len(machine_ids):
        _bad_state(path, "has duplicate branch machine_id values")
    if state.get("sandbox_id") in machine_ids:
        _bad_state(path, "sandbox_id aliases a branch machine_id")
    own_networks = [saved.get("network_id")
                    for saved in branches.values()
                    if isinstance(saved, dict)
                    and saved.get("own_network")
                    and saved.get("network_id")]
    all_networks = [saved.get("network_id")
                    for saved in branches.values()
                    if isinstance(saved, dict)
                    and saved.get("network_id")]
    if len(set(own_networks)) != len(own_networks) or \
            any(all_networks.count(n) > 1 for n in own_networks) or \
            (state.get("network_id")
             and state["network_id"] in own_networks):
        _bad_state(path, "has a shared own_network network_id")
    for name, saved in branches.items():
        where = f"branch {name!r}"
        # Egress label <-> wire value consistency, canonicalised by
        # the same validator fork/rollback use.
        from branchbox.core import normalize_egress
        label = saved.get("egress", "off")
        value = saved.get("egress_value")
        try:
            if label == "off" and value is not False:
                raise ValueError("off label without False value")
            if label == "open" and value is not True:
                raise ValueError("open label without True value")
            if label in ("allowlist", "custom"):
                if not isinstance(value, list):
                    raise ValueError("rule label without rule list")
                _label, canonical = normalize_egress(value)
                if canonical != value:
                    raise ValueError("egress rules not canonical")
                if label == "allowlist":
                    # Raw-list canonical label is always "custom";
                    # an allowlist label must carry allowlist shape:
                    # allow rules first, then both deny catch-alls.
                    # Deny-only (open-minus-deny) under an allowlist
                    # label is a posture lie, refused here.
                    allows = [r for r in value
                              if r.get("action") == "allow"]
                    tail = value[-2:] if len(value) >= 2 else []
                    if not allows or [r.get("to") for r in tail] != \
                            ["0.0.0.0/0", "::/0"] or any(
                            r.get("action") != "deny" for r in tail):
                        raise ValueError(
                            "allowlist label without allowlist shape")
        except ValueError:
            _bad_state(path, f"{where} egress label/value mismatch")
    return state


# -- commands ----------------------------------------------------------------

def _seed_workspace(client, machine, root: str) -> None:
    try:
        client.machine.fs.mkdir(machine, root)
    except Exception:
        pass                    # already exists on a real image, fine
    client.machine.fs.write(machine, f"{root}/task.txt",
                            "fix the bug, keep the tests green\n")


def _prevalidate_create(args) -> None:
    """Refuse bad image/root/ttl/egress BEFORE a sandbox exists on
    a real cluster (cleanup-on-error is the second line, not the
    validation strategy)."""
    from branchbox.core import _validate_ttl, normalize_egress
    _validate_ttl(args.ttl)
    normalize_egress(args.egress, args.allow)
    if not isinstance(args.root, str) or not args.root.startswith("/") \
            or len(args.root) > 4096 or "\x00" in args.root:
        raise ValueError("--root must be an absolute path")
    if not isinstance(args.image, str) or not args.image \
            or len(args.image) > 1024 \
            or any(c.isspace() for c in args.image):
        raise ValueError("--image must be a plain image reference")


def cmd_demo(args) -> int:
    _prevalidate_create(args)
    print(FAKE_BANNER if args.fake else REAL_BANNER)
    client, box, _control = _open_box(args.fake)
    sandbox = None
    try:
        sandbox = box.sandbox(args.image, command=["sleep", "infinity"],
                              egress=args.egress, allow=args.allow)
        print(f"sandbox {sandbox.id} phase={sandbox.phase}")
        _seed_workspace(client, sandbox, args.root)
        point = box.checkpoint(sandbox, name="before-risky-change")
        print(f"point {point.id} ready={point.ready}")
        branches = box.fork(point, args.branches, egress=args.egress,
                            allow=args.allow, ttl=args.ttl)
        for branch in branches:
            print(f"branch {branch.name} {branch.machine.id} "
                  f"egress={branch.egress}")
            client.machine.fs.write(
                branch.machine, f"{args.root}/attempt.txt",
                f"attempt by {branch.name}\n")
        results = box.run_all(
            branches, [["python3", "-c", f"print('attempt {i} done')"]
                       for i in range(len(branches))], parallel=True)
        for branch, result in zip(branches, results):
            print(f"run {branch.name} code={result.code} "
                  f"out={result.text.strip()!r}")
        if len(branches) >= 2:
            diff = box.diff(branches[0], branches[1], root=args.root)
            print(diff.summary())
            print(f"diff changed={diff.changed} added={diff.added} "
                  f"removed={diff.removed}")
        print(f"meter {json.dumps(box.meter_summary())}")
        if len(branches) >= 2:
            review = box.hold_for_review(branches[0], branches[1],
                                         root=args.root)
            print(f"review digest={review.digest} "
                  f"candidate {branches[1].name} hibernated while deciding")
            winner = box.keep_approved(branches[1], review,
                                       approved_by="demo-operator")
        else:
            winner = box.keep_winner(branches[0])
        print(f"winner {winner.name} kept; "
              f"remaining={sorted(box.branches)}")
        return 0
    except BaseException:
        # A failed demo must not leak its sandbox/branches on a
        # real cluster (cmd_branch already cleans up this way).
        for branch in list(box.branches.values()):
            try:
                box.discard(branch, force=True)
            except Exception:
                pass
        if sandbox is not None:
            try:
                box.discard_sandbox(sandbox)
            except Exception:
                pass
        raise
    finally:
        client.close()


def cmd_branch(args) -> int:
    _prevalidate_create(args)
    print(FAKE_BANNER if args.fake else REAL_BANNER)
    client, box, control = _open_box(args.fake)
    sandbox = None
    try:
        sandbox = box.sandbox(args.image, command=["sleep", "infinity"],
                              egress=args.egress, allow=args.allow)
        _seed_workspace(client, sandbox, args.root)
        point = box.checkpoint(sandbox, name="before-risky-change")
        branches = box.fork(point, args.branches, egress=args.egress,
                            allow=args.allow, ttl=args.ttl,
                            pin_point=args.pin)
        try:
            _save_state(args.state, box, fake=args.fake, control=control,
                        sandbox_id=sandbox.id, point_id=point.id)
        except BaseException:
            for branch in branches:     # unsaved branches would leak
                try:
                    box.discard(branch, force=True)
                except Exception:
                    pass
            if args.pin:
                try:
                    client.point.unpin(point)
                except Exception:
                    pass
            raise
        print(f"sandbox {sandbox.id} point {point.id}")
        for branch in branches:
            print(f"branch {branch.name} {branch.machine.id} "
                  f"egress={branch.egress}")
        print(f"state saved to {args.state}")
        return 0
    except BaseException:
        for branch in list(box.branches.values()):
            try:
                box.discard(branch, force=True)
            except Exception:
                pass
        if sandbox is not None:
            try:
                box.discard_sandbox(sandbox)
            except Exception:
                pass
        raise
    finally:
        client.close()


def _save_after(args, box, control, state, fn):
    """Run fn, then persist state even when fn partially failed:
    branches already discarded/run in the cluster (or fake control)
    must not be resurrected by a stale state file on the next command."""
    try:
        result = fn()
    except BaseException:
        # Persist partial progress, but a save failure must never
        # mask the original error (stale-state resurrection is
        # reported, the root cause stays visible).
        try:
            _save_state(args.state, box, fake=args.fake, control=control,
                        sandbox_id=state.get("sandbox_id"),
                        point_id=state.get("point_id"))
        except Exception as save_error:
            print(f"warning: state save failed after error: "
                  f"{save_error}; state file may be stale",
                  file=sys.stderr)
        raise
    _save_state(args.state, box, fake=args.fake, control=control,
                sandbox_id=state.get("sandbox_id"),
                point_id=state.get("point_id"))
    return result


def cmd_run(args) -> int:
    print(FAKE_BANNER if args.fake else REAL_BANNER)
    state = _load_state(args.state, args.fake)
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command and args.cmd:
        command = shlex.split(args.cmd)
    if not command:
        raise SystemExit("run needs a command: `run --state S -- python3 -V`")
    client, box, control = _open_box(args.fake, state)
    try:
        targets = ([box.get(args.branch)] if args.branch
                   else list(box.branches.values()))
        if not targets:
            raise SystemExit("no branches in state file")
        def go():
            results = box.run_all(targets, [command] * len(targets),
                                  parallel=True)
            for branch, result in zip(targets, results):
                print(f"run {branch.name} code={result.code} "
                      f"out={result.text.strip()!r}")
                if result.errors:
                    print(f"run {branch.name} err="
                          f"{result.errors.decode(errors='replace').strip()!r}")
            return 0 if all(r.code == 0 for r in results) else 1
        return _save_after(args, box, control, state, go)
    finally:
        client.close()


def cmd_diff(args) -> int:
    print(FAKE_BANNER if args.fake else REAL_BANNER)
    state = _load_state(args.state, args.fake)
    client, box, _control = _open_box(args.fake, state)
    try:
        diff = box.diff(box.get(args.left), box.get(args.right),
                        root=args.root)
        print(diff.summary())
        print(json.dumps(diff.to_dict(), indent=2))
        return 0
    finally:
        client.close()


def cmd_keep(args) -> int:
    print(FAKE_BANNER if args.fake else REAL_BANNER)
    state = _load_state(args.state, args.fake)
    client, box, control = _open_box(args.fake, state)
    try:
        # Do not trust the verified flag in the state file: re-check the
        # checkpoint marker in every branch before discarding any.
        def go():
            _reverify(box)
            winner = box.keep_winner(box.get(args.winner))
            print(f"winner {winner.name} kept; "
                  f"remaining={sorted(box.branches)}")
            return 0
        return _save_after(args, box, control, state, go)
    finally:
        client.close()


def _reverify(box) -> None:
    for branch in box.branches.values():
        if branch.marker_sha256:
            was_hibernated = branch.state == "hibernated"
            box._verify_branch(branch)
            if was_hibernated:
                # The smoke exec wakes the agent; a held candidate
                # goes straight back to sleep so reverify does not
                # defeat hold_for_review.
                box.hibernate(branch)
        else:
            branch.verified = False


def _state_cmd(args, fn) -> int:
    print(FAKE_BANNER if args.fake else REAL_BANNER)
    state = _load_state(args.state, args.fake)
    client, box, control = _open_box(args.fake, state)
    try:
        return _save_after(args, box, control, state,
                           lambda: fn(box, state))
    finally:
        client.close()


def cmd_review(args) -> int:
    def go(box, state):
        left, right = box.get(args.left), box.get(args.right)
        if args.hold:
            review = box.hold_for_review(left, right, root=args.root)
        else:
            review = box.review(left, right, root=args.root)
        print(json.dumps({"left": review.left, "right": review.right,
                          "root": review.root, "digest": review.digest,
                          "diff": review.diff,
                          "candidate_state": right.state}, indent=2))
        return 0
    return _state_cmd(args, go)


def cmd_keep_approved(args) -> int:
    def go(box, state):
        from branchbox.core import Review
        if not isinstance(args.digest, str) or len(args.digest) != 64 \
                or any(c not in "0123456789abcdef" for c in args.digest):
            raise ValueError("--digest must be a 64-char hex review digest")
        _reverify(box)
        review = Review(left=args.left, right=args.winner, root=args.root,
                        diff={}, digest=args.digest)
        winner = box.keep_approved(box.get(args.winner), review,
                                   approved_by=args.approved_by)
        print(f"winner {winner.name} kept after review; "
              f"remaining={sorted(box.branches)}")
        return 0
    return _state_cmd(args, go)


def cmd_lifecycle(args) -> int:
    def go(box, state):
        branch = box.get(args.branch)
        if args.command_name == "hibernate":
            box.hibernate(branch); print(f"{branch.name} hibernated")
        elif args.command_name == "wake":
            box.wake(branch); print(f"{branch.name} running")
        elif args.command_name == "discard":
            _reverify(box)
            print(f"{branch.name} discarded={box.discard(branch, force=args.force)}")
        return 0
    return _state_cmd(args, go)


def cmd_rollback(args) -> int:
    def go(box, state):
        from virtax.models import Point
        if not state.get("point_id"):
            raise SystemExit("state file has no point_id to roll back to")
        _reverify(box)
        replace = box.get(args.replace) if args.replace else None
        fresh = box.rollback(Point(id=state["point_id"]), name=args.name,
                             egress=args.egress, allow=args.allow,
                             ttl=args.ttl, replace=replace)
        print(f"rollback branch {fresh.name} {fresh.machine.id} "
              f"verified={fresh.verified}")
        return 0
    return _state_cmd(args, go)


def cmd_meter(args) -> int:
    print(FAKE_BANNER if args.fake else REAL_BANNER)
    state = _load_state(args.state, args.fake)
    client, box, _control = _open_box(args.fake, state)
    try:
        print(json.dumps(box.meter_summary(), indent=2))
        return 0
    finally:
        client.close()


def cmd_doctor(args) -> int:
    from branchbox.doctor import run_doctor
    report = run_doctor()
    if args.json:
        print(json.dumps(report))
    else:
        for check in report["checks"]:
            mark = "PASS" if check["passed"] else "FAIL"
            print(f"{mark} {check['name']}: {check['detail']}")
        print("doctor: " + ("all checks passed (offline; no cluster "
                            "contacted)" if report["passed"]
                            else "FAILED checks above"))
    return 0 if report["passed"] else 1


# -- argument parsing ----------------------------------------------------------

def _common(parser, *, state=False):
    parser.add_argument("--fake", action="store_true",
                        default=argparse.SUPPRESS,
                        help="in-memory fake control plane (not a cluster)")
    if state:
        parser.add_argument("--state", default="branchbox-state.json",
                            help="state file from `branchbox branch`")
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="branchbox")
    parser.add_argument("--fake", action="store_true", default=None,
                        help="in-memory fake control plane (not a cluster)")
    parser.add_argument("--branches", type=int, default=None,
                        help="branches for the bare demo invocation")
    sub = parser.add_subparsers(dest="command_name")

    demo = _common(sub.add_parser("demo", help="full fork story, one process"))
    demo.add_argument("--branches", type=int,
                      default=argparse.SUPPRESS)
    demo.add_argument("--image", default=DEFAULT_IMAGE)
    demo.add_argument("--egress", default="off",
                      choices=["off", "allowlist", "open"])
    demo.add_argument("--allow", action="append", default=None,
                      help="allowlist CIDR (repeatable), e.g. 203.0.113.0/24")
    demo.add_argument("--ttl", type=float, default=None,
                      help="branch TTL in seconds")
    demo.add_argument("--root", default=DEFAULT_ROOT)
    demo.set_defaults(func=cmd_demo)

    branch = _common(sub.add_parser("branch", help="fork branches, save state"),
                     state=True)
    branch.add_argument("--branches", type=int,
                        default=argparse.SUPPRESS)
    branch.add_argument("--image", default=DEFAULT_IMAGE)
    branch.add_argument("--egress", default="off",
                        choices=["off", "allowlist", "open"])
    branch.add_argument("--allow", action="append", default=None)
    branch.add_argument("--ttl", type=float, default=None)
    branch.add_argument("--root", default=DEFAULT_ROOT)
    branch.add_argument("--pin", action="store_true",
                        help="pin the checkpoint point for warm forks")
    branch.set_defaults(func=cmd_branch)

    run = _common(sub.add_parser("run", help="run a command in branches"),
                  state=True)
    run.add_argument("--branch", default=None,
                     help="one branch name; default all branches")
    run.add_argument("--cmd", default=None,
                     help="command as one quoted string")
    run.add_argument("command", nargs=argparse.REMAINDER,
                     help="command after --, e.g. -- python3 -V")
    run.set_defaults(func=cmd_run)

    diff = _common(sub.add_parser("diff", help="diff two branch filesystems"),
                   state=True)
    diff.add_argument("left")
    diff.add_argument("right")
    diff.add_argument("--root", default=DEFAULT_ROOT)
    diff.set_defaults(func=cmd_diff)

    keep = _common(sub.add_parser("keep", help="keep winner, discard rest"),
                   state=True)
    keep.add_argument("winner")
    keep.set_defaults(func=cmd_keep)

    review = _common(sub.add_parser(
        "review", help="diff + digest a candidate branch"), state=True)
    review.add_argument("left"); review.add_argument("right")
    review.add_argument("--root", default=DEFAULT_ROOT)
    review.add_argument("--hold", action="store_true",
                        help="hibernate the candidate while deciding")
    review.set_defaults(func=cmd_review)

    ka = _common(sub.add_parser(
        "keep-approved", help="keep a reviewed candidate by digest"),
        state=True)
    ka.add_argument("winner")
    ka.add_argument("--left", required=True, help="reference branch")
    ka.add_argument("--digest", required=True, help="digest from `review`")
    ka.add_argument("--approved-by", required=True,
                    help="named human approver")
    ka.add_argument("--root", default=DEFAULT_ROOT)
    ka.set_defaults(func=cmd_keep_approved)

    for name, help_text in (("hibernate", "scale a branch to zero"),
                            ("wake", "wake a hibernated branch"),
                            ("discard", "discard one branch")):
        cmd = _common(sub.add_parser(name, help=help_text), state=True)
        cmd.add_argument("branch")
        if name == "discard":
            cmd.add_argument("--force", action="store_true",
                             help="discard even if unverified")
        cmd.set_defaults(func=cmd_lifecycle)

    rb = _common(sub.add_parser(
        "rollback", help="start again from the saved point"), state=True)
    rb.add_argument("--name", default="rollback")
    rb.add_argument("--replace", default=None,
                    help="branch to discard once the rollback is running")
    rb.add_argument("--egress", default="off",
                    choices=["off", "allowlist", "open"])
    rb.add_argument("--allow", action="append", default=None)
    rb.add_argument("--ttl", type=float, default=None)
    rb.set_defaults(func=cmd_rollback)

    meter = _common(sub.add_parser("meter", help="local metering summary"),
                    state=True)
    meter.set_defaults(func=cmd_meter)

    doctor = sub.add_parser(
        "doctor", help="offline self-check, no network/credentials/cluster")
    doctor.add_argument("--json", action="store_true",
                        help="one JSON object; exit 0 only if all pass")
    doctor.set_defaults(func=cmd_doctor)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # --fake may appear before or after the subcommand
    args.fake = bool(getattr(args, "fake", None))
    if getattr(args, "branches", None) is None:
        args.branches = 3
    if not hasattr(args, "func"):       # bare `branchbox [--fake]`: demo
        args.image, args.egress, args.allow = DEFAULT_IMAGE, "off", None
        args.ttl, args.root = None, DEFAULT_ROOT
        args.func = cmd_demo
    if not 1 <= getattr(args, "branches", 1) <= 256:
        print("error: --branches must be in 1..256", file=sys.stderr); return 2
    try:
        return args.func(args)
    except (KeyError, ValueError, RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        # VirtaxError (cluster unreachable, auth, ...) is an
        # operator error with a clean message, not a traceback.
        from virtax import VirtaxError
        if isinstance(exc, VirtaxError):
            print(f"error: {exc}", file=sys.stderr)
            return 2
        raise


if __name__ == "__main__":
    raise SystemExit(main())
