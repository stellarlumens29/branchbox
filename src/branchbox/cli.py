"""branchbox CLI.

Subcommands:
  demo    full fork story in one process (sandbox -> checkpoint -> fork ->
          run_all -> diff -> meter -> keep winner)
  branch  create sandbox + checkpoint + N branches, save a state file
  run     run a command in one branch (or all) from a state file
  diff    filesystem diff between two branches from a state file
  keep    keep one winner branch, discard the rest, update the state file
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
import shlex
import sys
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
    }


def _load_fake(control, saved: dict) -> None:
    control.networks = saved.get("networks") or {}
    control.disks = saved.get("disks") or {}
    control.points = saved.get("points") or {}
    control.machines = saved.get("machines") or {}
    control.files = {mid: {path: base64.b64decode(data)
                           for path, data in files.items()}
                     for mid, files in (saved.get("files") or {}).items()}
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
            "wall_seconds": b.wall_seconds}
            for name, b in box.branches.items()},
        "fake_control": _dump_fake(control) if fake and control else None,
    }
    Path(path).write_text(json.dumps(state, indent=2) + "\n")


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
                wall_seconds=saved.get("wall_seconds", 0.0))
    return client, box, control


def _load_state(path: str, fake: bool) -> dict:
    try:
        state = json.loads(Path(path).read_text())
    except FileNotFoundError:
        raise SystemExit(f"no state file {path}; run `branchbox branch` first")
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
        winner = box.keep_winner(branches[0])
        print(f"winner {winner.name} kept; "
              f"remaining={sorted(box.branches)}")
        return 0
    finally:
        client.close()


def cmd_branch(args) -> int:
    print(FAKE_BANNER if args.fake else REAL_BANNER)
    client, box, control = _open_box(args.fake)
    try:
        sandbox = box.sandbox(args.image, command=["sleep", "infinity"],
                              egress=args.egress, allow=args.allow)
        _seed_workspace(client, sandbox, args.root)
        point = box.checkpoint(sandbox, name="before-risky-change")
        branches = box.fork(point, args.branches, egress=args.egress,
                            allow=args.allow, ttl=args.ttl)
        _save_state(args.state, box, fake=args.fake, control=control,
                    sandbox_id=sandbox.id, point_id=point.id)
        print(f"sandbox {sandbox.id} point {point.id}")
        for branch in branches:
            print(f"branch {branch.name} {branch.machine.id} "
                  f"egress={branch.egress}")
        print(f"state saved to {args.state}")
        return 0
    finally:
        client.close()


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
        results = box.run_all(targets, [command] * len(targets),
                              parallel=True)
        for branch, result in zip(targets, results):
            print(f"run {branch.name} code={result.code} "
                  f"out={result.text.strip()!r}")
            if result.errors:
                print(f"run {branch.name} err="
                      f"{result.errors.decode(errors='replace').strip()!r}")
        _save_state(args.state, box, fake=args.fake, control=control,
                    sandbox_id=state.get("sandbox_id"),
                    point_id=state.get("point_id"))
        return 0 if all(r.code == 0 for r in results) else 1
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
        winner = box.keep_winner(box.get(args.winner))
        _save_state(args.state, box, fake=args.fake, control=control,
                    sandbox_id=state.get("sandbox_id"),
                    point_id=state.get("point_id"))
        print(f"winner {winner.name} kept; remaining={sorted(box.branches)}")
        return 0
    finally:
        client.close()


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
    try:
        return args.func(args)
    except (KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
