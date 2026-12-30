"""Claude-blueprint distinguishing diagnostic for the live-proof legs.

Order (never upgrade while diagnosing):
  1. read-only cluster version check -- mixed builds stop first
  2. machine.exec(["true"]) five times on a fresh small machine
  3. whois listener/log on the worker, without exec -- only
     meaningful once exec passes; if init is unreachable the
     whois leg is UNTESTED, never failed
  4. Postgres fork alone, phase/ended-code/boot captured, 3x
  5. eBPF as root on a veth -- separate kernel-privilege leg

Go: exec 5/5, whois answers naming the machine, Postgres 3/3,
eBPF live pass; staged upgrade only afterwards.
Stop: mixed/unknown versions, fresh machine stays unreachable,
or any step needing reset/data loss.

Pure logic + fake mode; no root, no cluster mutation here.
Short lines only: BLUEPRINT-DIAG step=... verdict=...
"""
from __future__ import annotations

STEPS = ("versions", "exec_true_5x", "whois_worker",
         "postgres_alone_3x", "ebpf_root_veth")


def classify_versions(node_versions):
    """(verdict, detail): mixed/unknown builds stop diagnosis."""
    vals = [v for v in (node_versions or []) if v]
    if not vals:
        return "stop", "versions-unknown"
    if len(set(vals)) > 1:
        return "stop", "versions-mixed:" + ",".join(sorted(set(vals)))
    return "pass", vals[0]


def classify_exec(results):
    """results: list of bool, exactly the exec(["true"]) probes."""
    ok = sum(1 for r in (results or []) if r is True)
    total = len(results or [])
    if total >= 5 and ok == total:
        return "pass", f"{ok}/{total}"
    return "fail", f"{ok}/{total}"


def classify_whois(exec_verdict, whois):
    """Whois runs through exec, so unreachable init = untested."""
    if exec_verdict != "pass":
        return "untested", "init-unreachable"
    if (isinstance(whois, dict) and whois.get("found") is True
            and whois.get("machine")):
        return "pass", str(whois["machine"])
    return "fail", "whois-no-answer"


def classify_postgres(runs):
    """runs: list of dicts passed/cleanup/ended_code/phase."""
    runs = runs or []
    passed = [r for r in runs
              if r.get("passed") is True and r.get("cleanup") is True]
    if len(runs) >= 3 and len(passed) >= 3:
        return "pass", f"{len(passed)}/{len(runs)}"
    codes = [str(r.get("ended_code")) for r in runs
             if r.get("ended_code") is not None]
    detail = f"{len(passed)}/{len(runs)}"
    if codes:
        detail += " ended=" + ",".join(codes)
    elif runs:
        detail += " ended=none-transient-possible"
    return "fail", detail


def classify_ebpf(result):
    """Separate privilege leg; permission-denied is kernel policy."""
    if not isinstance(result, dict):
        return "untested", "not-run"
    if result.get("passed") is True and result.get("dry_run") is not True:
        return "pass", "live"
    if result.get("dry_run") is True:
        return "untested", "dry-run-not-live"
    if "permission" in str(result.get("failed", "")):
        return "fail", "kernel-privilege-root-cap-bpf-required"
    return "fail", str(result.get("failed", "unknown"))[:60]


def diagnose(evidence):
    """evidence dict -> (lines, go_bool). Honest, fail-closed."""
    ev = evidence or {}
    lines = []
    v_verdict, v_detail = classify_versions(ev.get("node_versions"))
    lines.append(f"BLUEPRINT-DIAG step=versions verdict={v_verdict} {v_detail}")
    if v_verdict == "stop":
        lines.append("BLUEPRINT-DIAG go=false blueprint_passed=false "
                     "reason=resolve-versions-first")
        return lines, False
    e_verdict, e_detail = classify_exec(ev.get("exec_true"))
    lines.append(f"BLUEPRINT-DIAG step=exec_true_5x verdict={e_verdict} {e_detail}")
    w_verdict, w_detail = classify_whois(e_verdict, ev.get("whois"))
    lines.append(f"BLUEPRINT-DIAG step=whois_worker verdict={w_verdict} {w_detail}")
    p_verdict, p_detail = classify_postgres(ev.get("postgres_runs"))
    lines.append(f"BLUEPRINT-DIAG step=postgres_alone_3x verdict={p_verdict} {p_detail}")
    b_verdict, b_detail = classify_ebpf(ev.get("ebpf"))
    lines.append(f"BLUEPRINT-DIAG step=ebpf_root_veth verdict={b_verdict} {b_detail}")
    go = all(v == "pass" for v in (e_verdict, w_verdict, p_verdict, b_verdict))
    # blueprint_passed aliases go= so the gate is never misread
    # as the Go language; go= kept for existing parsers.
    lines.append(f"BLUEPRINT-DIAG go={str(go).lower()} "
                 f"blueprint_passed={str(go).lower()} "
                 f"upgrade={'staged-after-pass' if go else 'held'}")
    return lines, go


if __name__ == "__main__":
    # Fake/current-evidence snapshot: honest not-yet-pass.
    lines, go = diagnose({
        "node_versions": ["0.1.25"],
        "exec_true": [False] * 5,
        "whois": None,
        "postgres_runs": [{"passed": False, "cleanup": True,
                           "ended_code": None,
                           "phase": "source-ready:machine-stopped"}],
        "ebpf": {"passed": False, "failed": "permission-denied"},
    })
    print("\n".join(lines))
    raise SystemExit(0 if go else 1)
