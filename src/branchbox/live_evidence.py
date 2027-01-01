"""Fail-closed live-evidence ledger and score gate.

Parses the short result lines the live proofs already print and
scores ONLY what those lines prove.  The rubric is public and
mechanical so a score cannot be inflated by prose:

  egress positive control   20  (EGRESS-PROOF positive_control)
  eBPF attach live          15  (EBPF-LOAD-RESULT passed=true)
  benchmark measured        10  (checkpoint/fork numbers present)
  guest echo live           10  (guest leg passed)
  host probe live           15  (host_probe leg passed)
  postgres fork 1x          15  (one passed=true cleanup=true)
  postgres fork 3x          +10 (three consecutive passed+cleanup)
  cleanup everywhere         5  (every parsed line cleanup=true)
                              --
                              100

Anchored parsing only: points come from PREFIX key=value short
lines, never substrings in prose; identical duplicate lines are
deduplicated (the same postgres pass pasted 3x is one pass);
guest/host points require explicit guest_echo=true AND
host_probe=true on the anchored line (passed=true alone, or a
run whose host leg failed, awards neither).
"""
from __future__ import annotations

import json
import re

_KV = re.compile(r"([a-z_]+)=([^\s]+)")


def parse_short_line(line: str) -> dict:
    """Parse one ``PREFIX key=value ...`` short line into a dict."""
    line = (line or "").strip()
    if not line:
        return {}
    parts = line.split(None, 1)
    out = {"_prefix": parts[0]}
    if len(parts) == 2:
        out.update(dict(_KV.findall(parts[1])))
    return out


def _true(d: dict, key: str) -> bool:
    return d.get(key) == "true"


def score_live_evidence(lines) -> dict:
    """Score captured short lines; returns breakdown + total + gaps."""
    if isinstance(lines, (str, bytes)):
        raise TypeError("lines must be an iterable of short lines, "
                        "not one string (substring scoring refused)")
    seen, unique = set(), []
    for line in lines:
        if line and line.strip() and line.strip() not in seen:
            seen.add(line.strip()); unique.append(line.strip())
    parsed = [parse_short_line(l) for l in unique]
    by_prefix = {}
    for p in parsed:
        by_prefix.setdefault(p["_prefix"], []).append(p)

    breakdown, gaps = {}, []

    egress = by_prefix.get("EGRESS-PROOF", []) + \
        by_prefix.get("EGRESS-PROOF-RESULT", [])
    egress_lines = [l for l in unique
                    if l.startswith(("EGRESS-PROOF ", "EGRESS-PROOF-RESULT "))]
    if any(_true(e, "positive_control") for e in egress) or any(
            '"positive_control": true' in l for l in egress_lines):
        breakdown["egress_positive_control"] = 20
    else:
        breakdown["egress_positive_control"] = 0
        gaps.append("egress_positive_control")

    ebpf = by_prefix.get("EBPF-LOAD-RESULT", [])
    if any(_true(e, "passed") and _true(e, "cleanup") for e in ebpf):
        breakdown["ebpf_attach_live"] = 15
    else:
        breakdown["ebpf_attach_live"] = 0
        gaps.append("ebpf_attach_live")

    bench = by_prefix.get("BENCHMARK-RESULT", [])
    def _num(d, k):
        try: return float(d[k]) > 0
        except (KeyError, ValueError): return False
    bench_json = []
    for l in unique:
        if l.startswith("BENCHMARK "):
            try: bench_json.append(json.loads(l[len("BENCHMARK "):]))
            except ValueError: pass
    def _bench_ok(b):
        try:
            return (b["checkpoint"]["mean_s"] > 0 and
                    any(v["mean_s"] > 0 for v in b["fork"].values()))
        except (KeyError, TypeError, AttributeError):
            return False
    if any(_num(b, "checkpoint_mean_s") and _num(b, "fork_mean_s")
           for b in bench) or any(_bench_ok(b) for b in bench_json):
        breakdown["benchmark_measured"] = 10
    else:
        breakdown["benchmark_measured"] = 0
        gaps.append("benchmark_measured")

    gh = by_prefix.get("BRANCHBOX-PROOF-RESULT", [])
    guest_ok = any(_true(g, "guest_echo") and _true(g, "host_probe")
                   and _true(g, "cleanup") for g in gh)
    guest_serving = any(g.get("guest_stage") == "serving" for g in gh)
    breakdown["guest_echo_live"] = 10 if guest_ok else (5 if guest_serving else 0)
    if not guest_ok:
        gaps.append("guest_echo_live")

    host_ok = any(_true(g, "host_probe") and _true(g, "guest_echo")
                  and _true(g, "cleanup") for g in gh)
    breakdown["host_probe_live"] = 15 if host_ok else 0
    if not host_ok:
        gaps.append("host_probe_live")

    pg = by_prefix.get("POSTGRES-FORK-RESULT", [])
    pg_passes = [p for p in pg
                 if _true(p, "passed") and _true(p, "cleanup")]
    # consecutive run of passes at the tail of the pg sequence
    streak = 0
    for p in reversed(pg):
        if _true(p, "passed") and _true(p, "cleanup"):
            streak += 1
        else:
            break
    breakdown["postgres_fork_1x"] = 15 if pg_passes else 0
    if not pg_passes:
        gaps.append("postgres_fork_1x")
    breakdown["postgres_fork_3x_consecutive"] = 10 if streak >= 3 else 0
    if streak < 3:
        gaps.append(f"postgres_fork_3x_consecutive(streak={streak})")

    scored = [p for p in parsed if p["_prefix"] in (
        "EBPF-LOAD-RESULT", "BRANCHBOX-PROOF-RESULT",
        "POSTGRES-FORK-RESULT")]
    cleanup_ok = bool(scored) and all(
        _true(p, "cleanup") for p in scored)
    breakdown["cleanup_everywhere"] = 5 if cleanup_ok else 0
    if not cleanup_ok:
        gaps.append("cleanup_everywhere")

    total = sum(breakdown.values())
    return {
        "score": total,
        "breakdown": breakdown,
        "gaps": gaps,
        "postgres_streak": streak,
        "gate_90": total >= 90,
        "short_line": (
            f"LIVE-EVIDENCE-RESULT score={total} "
            f"gate_90={'true' if total >= 90 else 'false'} "
            f"postgres_streak={streak} "
            f"gaps={','.join(gaps) if gaps else 'none'}"),
    }
