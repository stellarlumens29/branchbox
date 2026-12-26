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


def _load_fake(control, saved: dict) -> None:
    if not isinstance(saved, dict):
        raise SystemExit("state file fake_control is malformed")
    for table in ("networks", "disks", "points", "machines",
                  "files", "dirs", "point_files", "point_dirs"):
        if saved.get(table) is not None \
                and not isinstance(saved.get(table), dict):
            raise SystemExit(f"state file fake_control.{table} is malformed")
    for table in ("files", "point_files"):
        for _mid, files in (saved.get(table) or {}).items():
            if not isinstance(files, dict) or not all(
                    isinstance(v, str) for v in files.values()):
                raise SystemExit(
                    f"state file fake_control.{table} is malformed")
    for table in ("dirs", "point_dirs"):
        for _mid, dirs in (saved.get(table) or {}).items():
            if not isinstance(dirs, list) or not all(
                    isinstance(v, str) for v in dirs):
                raise SystemExit(
                    f"state file fake_control.{table} is malformed")
    control.networks = saved.get("networks") or {}
    control.disks = saved.get("disks") or {}
    control.points = saved.get("points") or {}
    control.machines = saved.get("machines") or {}
    try:
        control.files = {mid: {path: base64.b64decode(data, validate=True)
                               for path, data in files.items()}
                         for mid, files in (saved.get("files") or {}).items()}
    except Exception:
        raise SystemExit("state file fake_control.files is malformed")
    control.dirs = {mid: set(dirs)
                    for mid, dirs in (saved.get("dirs") or {}).items()}
    try:
        control.point_files = {
            pid: {path: base64.b64decode(data, validate=True)
                  for path, data in files.items()}
            for pid, files in (saved.get("point_files") or {}).items()}
    except Exception:
        raise SystemExit(
            "state file fake_control.point_files is malformed")
    control.point_dirs = {pid: set(dirs) for pid, dirs
                          in (saved.get("point_dirs") or {}).items()}
    highest = 0
    for table in (control.networks, control.disks, control.points,
                  control.machines):
        for key in table:
            suffix = key.rsplit("_", 1)[-1]
            if suffix.isdigit():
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
    target = Path(path)
    fd, tmp = tempfile.mkstemp(dir=str(target.parent or "."), prefix=".branchbox-state-")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(state, indent=2) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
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
    try:
        state = json.loads(Path(path).read_text())
    except FileNotFoundError:
        raise SystemExit(f"no state file {path}; run `branchbox branch` first")
    if not isinstance(state, dict) or not isinstance(state.get("branches") or {}, dict):
        raise SystemExit(f"state file {path} is not a branchbox state file")
    for _name, _saved in (state.get("branches") or {}).items():
        if not isinstance(_saved, dict) \
                or not isinstance(_saved.get("machine_id"), str) \
                or not isinstance(_saved.get("point_id"), str):
            raise SystemExit(f"state file {path} has a malformed branch {_name!r}")
        for _num in ("created_at", "expires_at", "execs", "input_bytes",
                     "output_bytes", "wall_seconds", "last_activity"):
            _v = _saved.get(_num)
            if _v is not None and (isinstance(_v, bool)
                                   or not isinstance(_v, (int, float))):
                raise SystemExit(
                    f"state file {path} branch {_name!r} has a "
                    f"non-numeric {_num}")
        for _str in ("egress", "marker_sha256", "parent", "state",
                     "network_name", "network_id"):
            _v = _saved.get(_str)
            if _v is not None and not isinstance(_v, str):
                raise SystemExit(
                    f"state file {path} branch {_name!r} has a "
                    f"non-string {_str}")
        if _saved.get("timeline") is not None \
                and not isinstance(_saved.get("timeline"), list):
            raise SystemExit(
                f"state file {path} branch {_name!r} has a bad timeline")
        _ev = _saved.get("egress_value")
        if _ev is not None and not isinstance(_ev, (bool, list)):
            raise SystemExit(
                f"state file {path} branch {_name!r} has a bad egress_value")
    if bool(state.get("fake")) != fake:
        raise SystemExit(
            f"state file {path} was made with "
            f"{'--fake' if state.get('fake') else 'a real cluster'}; "
            "pass matching flags")
    return state


# -- commands ----------------------------------------------------------------

def _seed_workspace(client, machine, root: str) -> None:
    try:
        client.machine.fs.mkdir(machine, root)
    except Exception:
        pass                    # already exists on a real image, fine
    client.machine.fs.write(machine, f"{root}/task.txt",
                            "fix the bug, keep the tests green\n")


def cmd_demo(args) -> int:
    print(FAKE_BANNER if args.fake else REAL_BANNER)
    client, box, _control = _open_box(args.fake)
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
    finally:
        client.close()


def cmd_branch(args) -> int:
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
        return fn()
    finally:
        _save_state(args.state, box, fake=args.fake, control=control,
                    sandbox_id=state.get("sandbox_id"),
                    point_id=state.get("point_id"))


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
            box._verify_branch(branch)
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
    parser.add_argument("--branches", type=int, default=3,
                        help="branches for the bare demo invocation")
    sub = parser.add_subparsers(dest="command_name")

    demo = _common(sub.add_parser("demo", help="full fork story, one process"))
    demo.add_argument("--branches", type=int, default=3)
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
    branch.add_argument("--branches", type=int, default=3)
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
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # --fake may appear before or after the subcommand
    args.fake = bool(getattr(args, "fake", None))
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


if __name__ == "__main__":
    raise SystemExit(main())
