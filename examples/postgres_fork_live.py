"""Live Postgres fork proof on a REAL virtax cluster.

One point primitive, database lane: boot a Postgres source
machine (egress off, own network, trust auth on a unix socket
only -- no password, nothing listening on TCP), seed a marker
row, CHECKPOINT, capture a virtax point (memory + disk), fork
one branch machine from that point on its own isolated network,
then prove on the branch: pg_isready accepting, SELECT 1, the
pre-fork marker row present, a valid WAL LSN, and divergence
isolation (a row written only on the branch is absent on the
source). The evidence bundle publishes no connection string
unless every leg passes; cleanup (branch, source, point) is
itself a leg, so a leak fails the run.

    VIRTAX_API=<cluster> VIRTAX_API_KEY=<key> \
        python3 examples/postgres_fork_live.py

Prints one short POSTGRES-FORK-RESULT line on EVERY exit --
including import/config/runner crashes before the first leg
(a leg that dies silently reads as no-short-line and hides
the cause) -- (verdict, failed
legs, classified stage:reason on failure -- no ids, no raw log
text, no secrets) followed by one POSTGRES-FORK-PROOF JSON
line. BRANCHBOX_PG_QUIET=1 prints only the short line. Exit 0
only when every leg is exactly true; 1 leg failure; 2 bad
config. Knobs: BRANCHBOX_PG_IMAGE (default
docker.io/library/postgres:17-alpine), BRANCHBOX_PG_TIMEOUT
(overall seconds, default 600), BRANCHBOX_PG_READY_TIMEOUT
(per-machine readiness seconds, default 300). The overall
deadline is a hard wall shared by every stage: a cleanup
reserve is carved out first, source readiness is capped so
seed/checkpoint/fork/branch/evidence keep their share, and
sandbox/checkpoint/fork/exec/cleanup timeouts are clamped to
the time left before their stage boundary (passed through
where the client API accepts a timeout) -- no single stage,
source-ready included, can consume the whole budget and
starve cleanup.

Live: PASSED on a real boxd virtax 0.1.25 cluster
29 Dec 2026 00:46 WIB (exit 0, passed=true failed=none
lsn=0/1538970 cleanup=true, branch_ready/checkpoint/
fork_created/marker_present/divergence_isolated/evidence all
true) after mirror-registry/pre-pull/pool-cleanup plus the
cut-short fork retry + exec marker hash in this package.
One captured run, not yet 3x consecutive -- labelled as such
in docs/POSTGRES_FORK_PROOF.md, never inflated.
"""
from __future__ import annotations

import json
import math
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

LEGS = ("source_ready", "seed_written", "checkpoint",
        "fork_created", "branch_ready", "marker_present",
        "divergence_isolated", "evidence", "cleanup")
DEFAULT_IMAGE = "docker.io/library/postgres:17-alpine"
# Official entrypoint, no command override: overriding the image
# command bypassed the entrypoint root->postgres drop and every
# custom boot shell died source stopped live. Env trust auth +
# args-only listen restriction keeps entrypoint in charge of
# initdb and privilege drop; fork resumes captured process.
PG_ENV = {"POSTGRES_HOST_AUTH_METHOD": "trust",
          "POSTGRES_USER": "postgres",
          "PGDATA": "/var/lib/postgresql/data"}
PG_ARGS = ["-c", "listen_addresses=",
           "-c", "unix_socket_directories=/tmp",
           "-c", "fsync=on", "-c", "logging_collector=off"]
PSQL = ("psql -h /tmp -U postgres -d postgres "
        "-v ON_ERROR_STOP=1 -Atc ")


def _sanitize(text, limit=300):
    out = re.sub(
        r"(?i)\b(api[_-]?key|token|secret|password|authorization|"
        r"bearer)\b\s*[:=]?\s*\S+", r"\1=<redacted>", str(text or ""))
    out = re.sub(r"\b[A-Za-z0-9+/=_-]{40,}\b", "<redacted>", out)
    return " ".join(out.split())[:limit]


def classify(stage, error):
    # Structured VirtaxError cls/code/phase is the exact reason;
    # message slugs lose it behind redacted ids/digests.
    code_attr = getattr(error, "code", None)
    if isinstance(code_attr, str) and code_attr:
        fields = getattr(error, "fields", None) or {}
        parts = [getattr(error, "cls", None), code_attr]
        if isinstance(fields, dict):
            if fields.get("phase"):
                parts.append(f"phase-{fields['phase']}")
            ended = fields.get("ended")
            if isinstance(ended, dict) and ended:
                key = next(iter(ended))
                parts.append(f"ended-{key}-{ended[key]}")
        token = ":".join(str(p) for p in parts if p)
        return f"{stage}:" + re.sub(
            r"[^a-z0-9:._-]+", "-", token.lower())[:96]
    text = str(error or "").lower()
    for needle, code in (
            ("no such image", "no-such-image"),
            ("permission denied", "permission-denied"),
            ("connection refused", "connection-refused"),
            ("timed out", "timed-out"),
            ("deadline", "timed-out"),
            ("no space", "assets-no-room"),
            ("does not exist", "missing"),
            ("already exists", "already-exists"),
            ("cannot be run as root", "root-initdb"),
            ("no gosu", "no-privilege-drop"),
            ("wrong ownership", "data-dir-ownership"),
            ("could not create lock file", "lock-file"),
            ("partial-initdb", "partial-initdb"),
            ("no such file", "no-such-file"),
            ("exec format", "exec-format"),
            ("cannot do this in the", "machine-not-running"),
            ("machine stopped", "machine-stopped"),
            ("source stopped", "machine-stopped")):
        if needle in text:
            return f"{stage}:{code}"
    kind = type(error).__name__.lower() \
        if isinstance(error, BaseException) else "error"
    slug = re.sub(r"[^a-z0-9:._-]+", "-",
                  _sanitize(text, 64).lower()).strip("-")
    return f"{stage}:{kind}:{slug}"[:96] if slug else f"{stage}:{kind}"


def is_cut_short(error):
    """Transient stream truncation only (unavailable/cut-short,
    "file stream ended early", live 28-29 Dec 2026). Outcome-
    unknown / hash mismatch / permission must never retry:
    outcome-unknown may already have created the branch."""
    if getattr(error, "code", None) == "cut-short":
        return True
    text = str(error or "").lower()
    return "cut-short" in text or "file stream ended early" in text


def settings(env=None):
    env = os.environ if env is None else env

    def seconds(name, default):
        raw = env.get(name)
        if raw is None or raw == "":
            return float(default)
        try:
            value = float(raw)
        except ValueError:
            raise ValueError(f"{name} must be a number") from None
        if not math.isfinite(value) or value <= 0:
            raise ValueError(f"{name} must be > 0")
        return value

    image = env.get("BRANCHBOX_PG_IMAGE") or DEFAULT_IMAGE
    if not re.fullmatch(r"[A-Za-z0-9._/:@-]{1,200}", image):
        raise ValueError("BRANCHBOX_PG_IMAGE has unsafe characters")
    return {"image": image,
            "overall_timeout": seconds("BRANCHBOX_PG_TIMEOUT", 600),
            "ready_timeout": seconds(
                "BRANCHBOX_PG_READY_TIMEOUT", 300)}


def evaluate(result):
    failed = [leg for leg in LEGS if result.get(leg) is not True]
    return {"passed": not failed, "failed_legs": failed}


def short_result(result):
    failed = result.get("failed_legs") or []
    parts = ["POSTGRES-FORK-RESULT",
             f"passed={str(result.get('passed') is True).lower()}",
             "failed=" + (",".join(failed) if failed else "none")]
    if result.get("reason"):
        parts.append("reason=" + re.sub(
            r"[^a-z0-9:._-]+", "-", str(result["reason"]).lower()))
    if result.get("lsn"):
        parts.append(f"lsn={result['lsn']}")
    parts.append(
        f"cleanup={str(result.get('cleanup') is True).lower()}")
    return " ".join(parts)[:260]


def _supports(fn, name):
    import inspect
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return name in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD
        for p in params.values())


def _timeout_kw(fn, value, names=("timeout",)):
    """{name: value} for the first timeout kwarg fn accepts.

    sandbox/fork take create_timeout, exec takes timeout;
    checkpoint/discard take neither on the current client, so
    they get no kwarg (a TypeError there would fail the leg)
    and are bounded by the deadline checks around them plus
    the clamped connect/transport timeout. A client that does
    accept one receives the clamped stage budget."""
    if not value or value <= 0:
        return {}
    for name in names:
        if _supports(fn, name):
            return {name: value}
    return {}


def _budget(boundary, now, stage, cap=None):
    """Seconds left before boundary, clamped to cap.

    Raises TimeoutError when the stage boundary is already
    spent, so a stage never starts (or starts a retry) with
    time borrowed from a later stage's reserve."""
    remaining = boundary - now()
    if remaining <= 0:
        raise TimeoutError(
            f"overall deadline timed out before {stage}")
    return min(cap, remaining) if cap else remaining


def _exec(box, machine, script, timeout=60):
    result = box.client.machine.exec(
        machine, ["/bin/sh", "-c", script], timeout=timeout)
    out = result.text if hasattr(result, "text") else ""
    if isinstance(out, (bytes, bytearray)):
        out = bytes(out).decode(errors="replace")
    errors = getattr(result, "errors", b"") or b""
    if isinstance(errors, bytes):
        errors = errors.decode(errors="replace")
    return getattr(result, "code", 1), str(out).strip(), \
        _sanitize(errors)


def _check_deadline(deadline, now, stage):
    # Overall deadline is a hard wall: without checks between
    # stages a slow create/checkpoint/fork chain ran past it
    # and the runner killed the leg before any short line.
    if now() >= deadline:
        raise TimeoutError(
            f"overall deadline timed out before {stage}")


def _machine_phase(box, machine):
    """(phase, ended-code) or (None, None) if unreadable.

    A source whose boot command exited sits in phase=stopped
    with ended={code}; exec against it only ever errors, so
    polling pg_isready for the full ready timeout burned the
    leg budget and reported a bare not-ready. Naming the
    stopped phase + exit code is the difference between
    "postgres died at boot, code N" and a mystery timeout."""
    try:
        got = box.client.machine.get(machine)
    except Exception:  # noqa: BLE001 - best effort probe
        return None, None
    phase = getattr(got, "phase", None)
    ended = getattr(got, "ended", None) or {}
    code = ended.get("code") if isinstance(ended, dict) else None
    return phase, code


def _boot_log_reasons(box, machine):
    """Classified reason codes from the machine boot log.

    A stopped source with only "ended-code=N" is a mystery;
    the boot log tail names it (initdb refusal, no gosu,
    permission). Reason codes only -- raw log text never
    enters the result, same rule as guest/host diag."""
    reasons = []
    try:
        for line in box.client.machine.logs(machine, tail=50):
            text = getattr(line, "text", line)
            if isinstance(text, (bytes, bytearray)):
                text = bytes(text).decode(errors="replace")
            low = str(text).lower()
            if any(word in low for word in (
                    "error", "fatal", "refused", "denied",
                    "not found", "cannot", "no gosu",
                    "permission", "exited")):
                code = classify("boot", str(text))
                if code not in reasons:
                    reasons.append(code)
            if len(reasons) >= 4:
                break
    except Exception:  # noqa: BLE001 - diagnostics only
        pass
    return reasons


def _wait_ready(box, machine, deadline, now, sleep):
    attempts = 0
    last = ""
    stopped_since = None
    while True:
        attempts += 1
        # Phase check every attempt incl. first: wait=False create
        # may already be stopped; exec against it blocks 30s.
        phase, code = _machine_phase(box, machine)
        if phase in ("stopped", "failed") and code is None:
            # Transient boot phase on virtax 0.1.25: stopped
            # with no ended code can still become running
            # (measured 29 Dec 2026). Grace 60s before terminal.
            if stopped_since is None:
                stopped_since = now()
            if now() - stopped_since < 60.0 and now() < deadline:
                sleep(min(2.0, max(0.0, deadline - now())))
                continue
        if phase in ("stopped", "failed"):
            reasons = _boot_log_reasons(box, machine)
            suffix = (" boot=" + ",".join(reasons) if reasons else "")
            return False, attempts, (
                f"machine stopped phase={phase} "
                f"ended-code={code}{suffix}")
        if phase not in (None, "running", "started"):
            remaining = deadline - now()
            if remaining <= 0:
                return False, attempts, f"timed out phase={phase}"
            sleep(min(2.0, remaining))
            continue
        try:
            remaining = deadline - now()
            if remaining <= 0:
                return False, attempts, last or "timed out"
            code, out, err = _exec(
                box, machine,
                "pg_isready -h /tmp -U postgres; "
                + PSQL + "'SELECT 1'",
                # Exact clamp: int()/max(1, ...) rounded a
                # sub-second remainder UP past the boundary.
                timeout=min(30.0, remaining))
            last = out or err
            # Exact pg_isready suffix per line: a substring check
            # would read "not accepting connections" as ready.
            if code == 0 and any(
                    line.strip().endswith("- accepting connections")
                    for line in out.splitlines()) \
                    and "not accepting" not in out \
                    and out.rstrip().endswith("1"):
                return True, attempts, out
        except Exception as error:  # noqa: BLE001 - retry/fail
            last = _sanitize(f"{type(error).__name__}: {error}")
        remaining = deadline - now()
        if remaining <= 0:
            return False, attempts, last
        sleep(min(2.0, remaining))


def run_proof(box=None, *, env=None, now=time.monotonic,
              sleep=time.sleep) -> int:
    result = {leg: False for leg in LEGS}
    result.update({"ids": {}, "errors": {}})
    try:
        cfg = settings(env)
    except ValueError as error:
        result["cleanup"] = True
        result["reason"] = classify("config", error)
        result.update(evaluate(result))
        _print(result, env)
        return 2
    try:
        from branchbox.systems import (PostgresBranchPlan,
                                       postgres_fork_evidence)
    except Exception as error:  # noqa: BLE001 - short line
        result["cleanup"] = True
        result["reason"] = classify("import", error)
        result.update(evaluate(result))
        _print(result, env)
        return 2
    own = box is None
    source = branch = point = None
    overall = cfg["overall_timeout"]
    deadline = now() + overall
    # Budget split of the ONE overall deadline. Cleanup gets
    # its reserve first (work must finish by work_by, cleanup
    # by deadline); evidence and branch-ready reserves then
    # bound checkpoint/fork, and seed/checkpoint/fork reserve
    # bounds source readiness -- ready_timeout alone used to
    # let source_ready eat the entire overall budget, leaving
    # checkpoint/fork/cleanup to overrun or never run. Unused
    # time rolls forward: boundaries are computed from the
    # reserves, not fixed offsets, so a fast source gives
    # checkpoint/fork/branch more, never less.
    cleanup_reserve = min(60.0, overall * 0.10)
    work_by = deadline - cleanup_reserve
    evidence_reserve = min(60.0, overall * 0.08)
    branch_reserve = min(cfg["ready_timeout"], overall * 0.30)
    mid_reserve = min(180.0, overall * 0.12)  # seed+checkpoint+fork
    fork_reserve = min(120.0, overall * 0.08)
    result["timeouts"] = {
        "overall": overall,
        "cleanup_reserve": round(cleanup_reserve, 3),
        "evidence_reserve": round(evidence_reserve, 3),
        "branch_reserve": round(branch_reserve, 3),
        "mid_reserve": round(mid_reserve, 3)}
    stage = "connect"
    try:
        if own:
            from branchbox import Branchbox
            from virtax import connect
            # Transport timeout clamped too: a fixed 180s RPC
            # bound could itself overrun a short overall
            # deadline; it also bounds the timeout-less
            # get/logs/capture/remove RPCs below.
            box = Branchbox(
                connect(timeout=_budget(
                    work_by, now, "connect", cap=180.0)),
                default_ttl=900)
        stage = "source-create"
        _check_deadline(work_by, now, "source-create")
        # Unique names per run: a leaked machine/point from a
        # failed run must not collide with (or be mistaken for)
        # this run's source.
        suffix = f"{os.getpid()}-{int(now()) % 100000}"
        stage = "source-ready"
        # One fresh-machine retry when the source stops before
        # ready (boot command exited / OOM on a small shape):
        # a single stopped source must not fail the whole leg
        # when a second boot on a fresh disk can prove it.
        # 4GiB: initdb + CHECKPOINT + capture on 2GiB is the
        # shape that stopped live; guest/host proof uses 4GiB.
        # ONE source boundary for create+ready across BOTH
        # attempts: ready_timeout from now, but never into the
        # mid/branch/evidence/cleanup reserves. A retry does
        # not mint a fresh ready_timeout.
        source_by = min(
            now() + cfg["ready_timeout"],
            work_by - mid_reserve - branch_reserve
            - evidence_reserve)
        result["timeouts"]["source_budget"] = round(
            max(0.0, source_by - now()), 3)
        for attempt in (1, 2):
            # Raises before creating anything when the source
            # share is already spent (reserves >= overall).
            create_budget = _budget(source_by, now, "source-create")
            try:
                # wait=False: a stopped boot keeps its id, so
                # _wait_ready can name phase/ended + boot-log
                # reason and cleanup removes exactly it. wait=True
                # raised did-not-arrive and hid all three.
                _kw = {}
                if _supports(box.sandbox, "wait"):
                    _kw["wait"] = False
                # Create gets at most 70% of the remaining
                # source share so readiness polling keeps a
                # slice; clamped create_timeout replaces the
                # 300s client default that ignored the deadline.
                _kw.update(_timeout_kw(
                    box.sandbox,
                    min(300.0, create_budget * 0.7),
                    names=("create_timeout", "timeout")))
                source = box.sandbox(
                    cfg["image"],
                    name=f"branchbox-pg-source-{suffix}-{attempt}",
                    args=PG_ARGS, env=PG_ENV,
                    egress="off", cpus=2, memory=4 * 1024 ** 3,
                    **_kw)
            except Exception as error:  # noqa: BLE001
                # Structured transient create failure gets the
                # same one fresh-machine retry as a stopped boot;
                # exact code is recorded either way.
                result["errors"][f"source-create-{attempt}"] = \
                    classify("source-create", error)
                if attempt == 2 or getattr(error, "code", None) not in (
                        "no-room", "cannot-start", "unreachable",
                        "timed-out", "called-off", "overtaken"):
                    raise
                source = None
                continue
            result["ids"]["source"] = source.id
            result["source_boot_attempts"] = attempt
            ok, attempts, detail = _wait_ready(
                box, source, source_by, now, sleep)
            result["source_ready"] = ok
            result["source_attempts"] = attempts
            if ok:
                break
            if "machine stopped" not in detail or attempt == 2:
                raise RuntimeError(
                    f"source not ready: {detail}")
            try:
                # Bounded by what is left of the source share;
                # the retry boot keeps the rest, not a new one.
                box.discard_sandbox(source, **_timeout_kw(
                    box.discard_sandbox,
                    max(0.0, source_by - now())))
            except Exception as error:  # noqa: BLE001
                # Retry anyway, but a leaked stopped source is
                # recorded, never silently forgotten.
                result["errors"]["source-retry-discard"] = \
                    _sanitize(error)
            source = None
        # Seed+checkpoint+fork must finish by mid_by so
        # branch-ready/evidence/cleanup keep their reserves;
        # checkpoint additionally leaves fork_reserve for fork.
        mid_by = work_by - branch_reserve - evidence_reserve
        stage = "seed"
        code, out, err = _exec(box, source, PSQL + (
            "'CREATE TABLE IF NOT EXISTS branchbox_proof "
            "(id int PRIMARY KEY, note text); "
            "INSERT INTO branchbox_proof VALUES (1, $$pre-fork$$) "
            "ON CONFLICT (id) DO UPDATE SET note=EXCLUDED.note; "
            "CHECKPOINT; SELECT note FROM branchbox_proof "
            "WHERE id=1'"),
            timeout=_budget(mid_by - fork_reserve, now, "seed",
                            cap=60.0))
        result["seed_written"] = code == 0 and out.endswith("pre-fork")
        if not result["seed_written"]:
            raise RuntimeError(f"seed failed: {out} {err}")
        stage = "checkpoint"
        point = box.checkpoint(
            source, name=f"branchbox-pg-point-{suffix}",
            **_timeout_kw(
                box.checkpoint,
                _budget(mid_by - fork_reserve, now, "checkpoint",
                        cap=300.0),
                names=("timeout", "create_timeout")))
        result["ids"]["point"] = point.id
        result["checkpoint"] = True
        stage = "fork"
        # Bounded cut-short retry (29 Dec 2026, the route that
        # passed live): fork partial failure discards branches
        # already made in core, so a cut-short retry cannot
        # leak or double-register; every other error class
        # (outcome-unknown included) raises immediately.
        branches = None
        for fork_attempt in (1, 2, 3):
            result["fork_attempts"] = fork_attempt
            try:
                branches = box.fork(
                    point, 1,
                    prefix=f"branchbox-pg-branch-{suffix}",
                    egress="off",
                    **_timeout_kw(
                        box.fork,
                        _budget(mid_by, now, "fork", cap=300.0),
                        names=("create_timeout", "timeout")))
                break
            except Exception as error:  # noqa: BLE001 - classified
                if fork_attempt == 3 or not is_cut_short(error):
                    raise
                result["errors"][f"fork-{fork_attempt}"] = \
                    classify("fork", error)
                sleep(min(1.0 * fork_attempt,
                          max(0.0, mid_by - now())))
        branch = branches[0]
        result["ids"]["branch"] = branch.machine.id
        result["fork_created"] = True
        stage = "branch-ready"
        # Branch readiness likewise cannot eat evidence or
        # the cleanup reserve.
        ready_by = min(now() + cfg["ready_timeout"],
                       work_by - evidence_reserve)
        ok, attempts, detail = _wait_ready(
            box, branch.machine, ready_by, now, sleep)
        result["branch_ready"] = ok
        result["branch_attempts"] = attempts
        if not ok:
            raise RuntimeError(f"branch not ready: {detail}")
        stage = "marker"
        code, out, err = _exec(box, branch.machine, PSQL + (
            "'SELECT note FROM branchbox_proof WHERE id=1'"),
            timeout=_budget(work_by, now, "marker", cap=60.0))
        result["marker_present"] = code == 0 and out == "pre-fork"
        stage = "divergence"
        code, out, err = _exec(box, branch.machine, PSQL + (
            "'INSERT INTO branchbox_proof VALUES "
            "(2, $$branch-only$$) ON CONFLICT (id) DO NOTHING; "
            "SELECT count(*) FROM branchbox_proof WHERE id=2'"),
            timeout=_budget(work_by, now, "divergence", cap=60.0))
        branch_has = code == 0 and out.endswith("1")
        code, out, err = _exec(box, source, PSQL + (
            "'SELECT count(*) FROM branchbox_proof WHERE id=2'"),
            timeout=_budget(work_by, now, "divergence", cap=60.0))
        source_has = not (code == 0 and out == "0")
        result["divergence_isolated"] = bool(
            branch_has and not source_has)
        stage = "evidence"
        _check_deadline(work_by, now, "evidence")
        # Real evidence legs, measured on the branch now (not
        # hardcoded): pg_isready output, SELECT 1, LSN, and
        # recovery state. Boolean || text renders 'false' in
        # Postgres, not 'f' -- accepting only 'f' failed this
        # leg on every healthy branch.
        code, ready_out, err = _exec(
            box, branch.machine,
            "pg_isready -h /tmp -U postgres; "
            + PSQL + "'SELECT 1'",
            timeout=_budget(work_by, now, "evidence", cap=60.0))
        select_one = code == 0 and ready_out.rstrip().endswith("1")
        code, lsn, err = _exec(box, branch.machine, PSQL + (
            "'SELECT pg_current_wal_lsn() || $$|$$ || "
            "pg_is_in_recovery()'"),
            timeout=_budget(work_by, now, "evidence", cap=60.0))
        lsn_value, _, recovery = lsn.strip().splitlines()[-1] \
            .partition("|") if lsn.strip() else ("", "", "")
        result["lsn"] = lsn_value.strip()
        result["recovery"] = recovery.strip().lower()
        plan = PostgresBranchPlan("branchbox_pg_source",
                                  "branchbox_pg_branch", point.id)
        bundle = plan.evidence(
            pg_isready_out=ready_out,
            wal_replayed=result["recovery"] in ("f", "false"),
            lsn=result["lsn"],
            select_one=select_one)
        result["evidence"] = bool(
            bundle["passed"] and result["marker_present"]
            and result["divergence_isolated"])
        result["evidence_bundle"] = bundle
    except Exception as error:  # noqa: BLE001 - leg failure
        result["errors"][stage] = _sanitize(
            f"{type(error).__name__}: {error}", 400)
        result["reason"] = classify(stage, error)
    finally:
        # Cleanup spends only its reserve: bounded by the
        # overall deadline, on the same clock/sleep as work.
        result["cleanup"] = _cleanup(
            box, source, branch, point, result,
            sleep=sleep, deadline=deadline, now=now)
        if own and box is not None:
            try:
                box.client.close()
            except Exception:  # noqa: BLE001 - best effort
                pass
    try:
        result.update(evaluate(result))
        result["fork_evidence"] = postgres_fork_evidence(result)
        if result["passed"] != result["fork_evidence"]["passed"]:
            result["passed"] = False
    except Exception as error:  # noqa: BLE001 - short line
        result["passed"] = False
        result.setdefault("reason", classify("evidence", error))
    _print(result, env)
    return 0 if result["passed"] else 1


def _cleanup(box, source, branch, point, result,
             sleep=None, attempts=4, deadline=None,
             now=None) -> bool:
    """Discard branch/source/point with retries: discard is async
    and point-remove right after fork-discard fails in-use live,
    leaking the point. Missing counts as cleaned.

    Bounded by deadline (the cleanup reserve): the remaining
    reserve is split across the assets still to remove, so one
    failing discard's retries/sleeps cannot starve the others,
    retry sleeps clamp to the asset's slice, and timeouts pass
    through clamped where the client accepts one. Every asset
    still gets a first attempt even if work overran into the
    reserve -- a leak is worse than a late cleanup -- but no
    retry or sleep starts past the deadline."""
    import time as _time
    sleep = sleep or _time.sleep
    now = now or _time.monotonic
    if box is None:
        return True
    assets = []
    if branch is not None:
        assets.append(("branch", lambda budget: box.discard(
            branch, force=True,
            **_timeout_kw(box.discard, budget))))
    if source is not None:
        assets.append(("source", lambda budget:
                       box.discard_sandbox(
                           source,
                           **_timeout_kw(box.discard_sandbox,
                                         budget))))
    if point is not None:
        def _remove_point(budget):
            try:
                box.client.point.unpin(
                    point, **_timeout_kw(
                        box.client.point.unpin, budget))
            except Exception:  # noqa: BLE001 - remove decides
                pass
            box.client.point.remove(
                point, **_timeout_kw(
                    box.client.point.remove, budget))
        assets.append(("point", _remove_point))
    errors = []
    for index, (label, fn) in enumerate(assets):
        remaining_assets = len(assets) - index
        if deadline is None:
            asset_by = None
        else:
            # Fair slice of what is left; unused slice from a
            # fast asset rolls into the next asset's share.
            asset_by = now() + max(
                0.0, deadline - now()) / remaining_assets
        last = None
        for attempt in range(max(1, attempts)):
            budget = None if asset_by is None else \
                max(0.0, asset_by - now())
            try:
                fn(budget)
                last = None
                break
            except Exception as error:  # noqa: BLE001 - leg
                text = f"{type(error).__name__} {error}".lower()
                if any(k in text for k in
                       ("not found", "missing", "no such")):
                    last = None
                    break
                last = error
                if attempt + 1 >= attempts:
                    break
                delay = min(2.0 * (attempt + 1), 8.0)
                if asset_by is not None:
                    delay = min(delay, asset_by - now())
                    if delay <= 0:
                        break
                sleep(delay)
        if last is not None:
            errors.append(f"{label}: {_sanitize(last)}")
    if errors:
        result["errors"]["cleanup"] = "; ".join(errors)[:400]
    return not errors


def _print(result, env=None):
    print(short_result(result), flush=True)
    env = os.environ if env is None else env
    if env.get("BRANCHBOX_PG_QUIET") != "1":
        print("POSTGRES-FORK-PROOF " +
              json.dumps(result, sort_keys=True), flush=True)


def main() -> int:
    try:
        return run_proof()
    except Exception as error:  # noqa: BLE001 - short line always
        print("POSTGRES-FORK-RESULT passed=false "
              "failed=" + ",".join(LEGS)
              + " reason=" + classify("runner", error)
              + " cleanup=false", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
