"""Sweep leaked Branchbox proof assets off the cluster.

Why: every failed live run can leak machines/points/disks/
networks (cleanup=false in a short line). Leaked machines hold
worker memory/CPU, so later runs die "no worker has room for
the machine" even though nothing real is running -- the leak
wedges the proof exactly like the stale registry daemon did.

Scope is deliberately narrow: only assets whose name matches
a full Branchbox proof-name shape (role + run suffix, see
_ours) are removed -- never a bare prefix match, which would
delete an operator asset merely named branchbox-pg-*. Operator
machines,
other tenants, and unnamed assets are never touched. Order is
machines (with their disks) -> points -> unused named disks ->
networks, repeated for a few passes because a network only
removes once its machines are gone and a point only once its
forks are gone.

Prints one short line, never ids/secrets:
  ASSETS-RESULT passed=true removed_machines=N removed_points=N
  removed_disks=N removed_networks=N failed=0
Exit 0 only when every listed Branchbox asset is gone.
"""
from __future__ import annotations

import os
import re
import sys

# Proof asset name shapes. Guest/host:
# branchbox-guest-host-proof[-net]-<run-suffix>. Postgres:
# branchbox-pg-source/point/branch-<run-suffix>, own fork/sandbox
# networks branchbox-branchbox-pg-source/branch-<...>-<hex>.
# A bare prefix is NOT enough: branchbox-pg-backup,
# branchbox-pg-disk, branchbox-guest-host-proof and
# branchbox-guest-host-proof-net (no run suffix) are operator-
# looking names and are never swept. Residual: an operator asset
# deliberately named exactly like a proof run is indistinguishable
# from a leak by name alone.
_SUFFIX = r"[a-z0-9]+(?:-[a-z0-9]+)*"
_PROOF_NAME = re.compile(
    r"branchbox-guest-host-proof(?:-net)?-" + _SUFFIX
    + r"|branchbox-pg-(?:source|point|branch)-" + _SUFFIX
    + r"|branchbox-branchbox-pg-(?:source|branch)-" + _SUFFIX)
PREFIXES = ("branchbox-guest-host-proof", "branchbox-pg-",
            "branchbox-branchbox-pg-")
NETWORK_PREFIXES = PREFIXES


def _ours(name, prefixes=None) -> bool:
    # ``prefixes`` kept for call-site compatibility; the shape
    # check above is the scope, for every asset kind.
    # The bare network name would otherwise parse as the machine
    # shape with run suffix "net".
    if name == "branchbox-guest-host-proof-net":
        return False
    return isinstance(name, str) and len(name) <= 200 \
        and _PROOF_NAME.fullmatch(name) is not None


def _reason(error) -> str:
    text = f"{type(error).__name__} {error}".lower()
    for needles, code in (
            (("no worker has room", "no-room", "no room"),
             "no-worker-room"),
            (("no api", "virtax_api is not set", "not set"),
             "no-api"),
            (("connection refused", "unavailable"), "unavailable"),
            (("permission", "unauthorized", "auth"), "auth-failed"),
            (("not found", "missing", "no such"), "missing"),
            (("in use", "busy", "conflict", "still"), "in-use"),
            (("timed out", "deadline"), "timed-out")):
        if any(needle in text for needle in needles):
            return code
    return "remove-failed"


def sweep(client, passes=3) -> dict:
    """Remove leaked Branchbox proof assets; return counts.

    Never raises for a single asset: failures are counted and
    classified so the short line names the class. A list call
    failing outright is a failure too (assets unknown != clean).
    """
    if isinstance(passes, bool) or not isinstance(passes, int) \
            or not 1 <= passes <= 5:
        raise ValueError("passes must be an int in 1..5")
    counts = {"machines": 0, "points": 0, "disks": 0,
              "networks": 0, "failed": 0, "reason": "none"}
    remaining = set()
    removed_ids = {kind: set() for kind in
                   ("machines", "points", "disks", "networks")}

    def mark_removed(kind, asset_id):
        # The same id can be listed again on a later pass (stale
        # list, remove-then-missing): count each asset once.
        if asset_id not in removed_ids[kind]:
            removed_ids[kind].add(asset_id)
            counts[kind] += 1

    def note_failure(error):
        counts["failed"] += 1
        if counts["reason"] == "none":
            counts["reason"] = _reason(error)

    def collect(kind, list_fn):
        # Bounded, deduped, id-validated listing: a hostile/buggy
        # list answer (100k rows, duplicate ids, id=None) must not
        # turn the sweep into an unbounded remove loop or a
        # remove(None) against an unnamed asset.
        try:
            listed = list_fn()
        except Exception as error:  # noqa: BLE001 - classified
            note_failure(error)
            remaining.add(f"{kind}-unknown")
            return []
        assets, seen = [], set()
        for asset in listed or []:
            if not _ours(getattr(asset, "name", None)):
                continue
            asset_id = getattr(asset, "id", None)
            if not isinstance(asset_id, str) or not asset_id \
                    or len(asset_id) > 256 \
                    or any(c.isspace() or ord(c) < 32
                           for c in asset_id):
                note_failure(ValueError("bad asset id"))
                remaining.add(f"{kind}-unknown")
                continue
            if asset_id in seen:
                continue
            seen.add(asset_id)
            assets.append(asset)
            if len(assets) > 10000:
                note_failure(ValueError("too many listed assets"))
                remaining.add(f"{kind}-unknown")
                break
        return assets

    for _ in range(passes):
        remaining = set()
        # Machines first: they hold the worker room.
        machines = collect("machines", client.machine.list)
        for machine in machines:
            try:
                client.machine.remove(machine.id, disks="all")
                mark_removed("machines", machine.id)
            except Exception:  # noqa: BLE001 - retry after stop
                try:
                    # wait=True: remove right after an async stop
                    # races the worker and fails in-use live.
                    try:
                        client.machine.stop(machine.id, force=True,
                                            wait=True, timeout=60)
                    except TypeError:
                        client.machine.stop(machine.id, force=True)
                    client.machine.remove(machine.id, disks="all")
                    mark_removed("machines", machine.id)
                except Exception as error:  # noqa: BLE001
                    if _reason(error) == "missing":
                        mark_removed("machines", machine.id)
                    else:
                        note_failure(error)
                        remaining.add(machine.id)
        # Points (Postgres fork points hold pool room).
        points = collect("points", client.point.list)
        for point in points:
            try:
                try:
                    client.point.unpin(point.id)
                except Exception:  # noqa: BLE001 - remove decides
                    pass
                client.point.remove(point.id)
                mark_removed("points", point.id)
            except Exception as error:  # noqa: BLE001
                if _reason(error) == "missing":
                    mark_removed("points", point.id)
                else:
                    note_failure(error)
                    remaining.add(point.id)
        # Unused named disks only: a disk still attached to a
        # machine that survived must not be yanked under it.
        disks = collect(
            "disks", lambda: client.disk.list(unused=True))
        for disk in disks:
            try:
                try:
                    client.disk.unpin(disk.id)
                except Exception:  # noqa: BLE001 - remove decides
                    pass
                client.disk.remove(disk.id)
                mark_removed("disks", disk.id)
            except Exception as error:  # noqa: BLE001
                if _reason(error) == "missing":
                    mark_removed("disks", disk.id)
                else:
                    note_failure(error)
                    remaining.add(disk.id)
        # Networks last: removable once members are gone.
        networks = collect("networks", client.network.list)
        for network in networks:
            try:
                client.network.remove(network.id)
                mark_removed("networks", network.id)
            except Exception as error:  # noqa: BLE001
                if _reason(error) == "missing":
                    mark_removed("networks", network.id)
                else:
                    note_failure(error)
                    remaining.add(network.id)
        if not remaining:
            break
    counts["passed"] = not remaining
    if not remaining:
        # A failure a later pass repaired is not a failure of
        # the sweep; counting it made passed=true failed=N
        # lines the runner read as a failed sweep.
        counts["failed"] = 0
        counts["reason"] = "none"
    else:
        counts["failed"] = max(counts["failed"], len(remaining))
        if counts["reason"] == "none":
            counts["reason"] = "in-use"
    return counts


def short_line(counts) -> str:
    counts = counts if isinstance(counts, dict) else {}
    def _n(key):
        value = counts.get(key, 0)
        return value if isinstance(value, int) \
            and not isinstance(value, bool) and value >= 0 else 0
    reason = counts.get("reason", "none")
    if not isinstance(reason, str) or not re.fullmatch(
            r"[a-z0-9-]{1,32}", reason):
        reason = "remove-failed"
    return ("ASSETS-RESULT "
            f"passed={str(counts.get('passed') is True).lower()} "
            f"removed_machines={_n('machines')} "
            f"removed_points={_n('points')} "
            f"removed_disks={_n('disks')} "
            f"removed_networks={_n('networks')} "
            f"failed={_n('failed')} "
            f"reason={reason}")


def main(argv=None) -> int:
    if os.environ.get("BRANCHBOX_ASSETS_SWEEP", "1") == "0":
        print("ASSETS-RESULT passed=false removed_machines=0 "
              "removed_points=0 removed_disks=0 "
              "removed_networks=0 failed=0 reason=disabled")
        return 1
    client = None
    try:
        sys.path.insert(0, str(
            __import__("pathlib").Path(__file__).resolve()
            .parent.parent / "src"))
        from virtax import connect
        client = connect(timeout=180.0)
        counts = sweep(client)
    except Exception as error:  # noqa: BLE001 - short line only
        counts = {"machines": 0, "points": 0, "disks": 0,
                  "networks": 0, "failed": 1,
                  "reason": _reason(error), "passed": False}
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001 - best effort
                pass
    print(short_line(counts), flush=True)
    return 0 if counts.get("passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
