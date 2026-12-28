"""Dashboard + metrics + HTTP API for Branchbox (stdlib only).

Loopback by default; non-loopback bind requires a bearer token.
Read-only: no endpoint mutates branches (keep/discard stay in code
behind the review gate, never one HTTP call away from an agent).

Panels: KPI cards, egress/state breakdown, per-branch exec/wall/byte
charts (server-rendered SVG, no external assets), branch table with
TTL/idle/verified, transactional timeline (committed vs rolled back),
attestation hash-chain status per branch, and a live event stream
(SSE) fed by the Branchbox event journal.

Security notes (audited):
- token auth on every route incl. the SSE stream, constant-time
  compare, token never accepted in the query string (logs/referer);
  the browser UI keeps it in sessionStorage and sends it as a header
  via fetch-stream (EventSource cannot set Authorization).
- Host header must be loopback when bound to loopback, and Origin
  (when sent) must match Host: DNS-rebinding / cross-site reads of a
  loopback dashboard are refused. No CORS headers are ever emitted.
- all branch-controlled strings are HTML-escaped server-side and
  inserted with textContent client-side; CSP locks the page to
  inline style/script + same-origin connect, no framing, no referrer.
- connections are capped (MAX_CONNECTIONS threads max, excess get
  an immediate 503); SSE clients are bounded separately, heartbeated,
  resumable via
  Last-Event-ID / ?since=, and ?once=1 drains and closes (tests).
- query params are validated/clamped; no filesystem is ever served,
  so there is no path-traversal surface; errors never leak traces.
"""
from __future__ import annotations

import html
import ipaddress
import socket
import json
import math
import re
import secrets
import threading
import time
import warnings
from itertools import islice
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

MAX_STREAM_CLIENTS = 32
# Every accepted connection gets a thread; without a cap a slowloris
# (or a port scan holding sockets open) grows threads without bound.
# SSE clients are separately capped below this ceiling.
MAX_CONNECTIONS = 64
# Crafted/duck-typed snapshot caps: rendering and Prometheus
# cardinality stay bounded no matter what a snapshot carries.
MAX_SNAPSHOT_BRANCHES = 512
MAX_SNAPSHOT_TIMELINE = 512
MAX_SNAPSHOT_EVENTS = 512
MAX_LABEL_CHARS = 256


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a hard connection ceiling: excess
    connections get an immediate 503 and are closed, never queued
    into unbounded threads."""
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, *args, max_connections=MAX_CONNECTIONS, **kw):
        if isinstance(max_connections, bool) or \
                not isinstance(max_connections, int) or \
                not 1 <= max_connections <= 4096:
            raise ValueError("max_connections must be an int in 1..4096")
        self._connection_slots = threading.BoundedSemaphore(
            max_connections)
        super().__init__(*args, **kw)

    def process_request(self, request, client_address):
        if not self._connection_slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connection_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_slots.release()
EGRESS_COLORS = {"off": "#2e7d32", "allowlist": "#1565c0", "open": "#c62828"}
STATE_COLORS = {"running": "#2e7d32", "hibernated": "#6a1b9a"}


def _is_loopback(host):
    if not isinstance(host,str):
        return False
    if host.lower().rstrip(".") == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _num(value, default=0):
    """Finite number or default: crafted/duck-typed snapshots must not
    inject markup/metrics or crash rendering via numeric fields."""
    if isinstance(value,bool) or not isinstance(value,(int,float)):
        return default
    if isinstance(value,int):
        # math.isfinite(10**400) raises OverflowError: a crafted
        # counter must degrade to default, not 500 the dashboard.
        return value if abs(value) <= 10**18 else default
    return value if math.isfinite(value) else default


def _int(value, default=0):
    return int(_num(value, default))


def _host_only(host_header):
    host = (host_header or "").strip()
    if host.startswith("["):  # [::1]:8765
        return host[1:].split("]", 1)[0]
    return host.rsplit(":", 1)[0] if ":" in host else host


def _clean_text(value, max_len=MAX_LABEL_CHARS):
    """Bounded display text: control + bidi/format characters
    (U+202E and friends) become spaces so a branch label cannot
    spoof the dashboard/metrics rendering."""
    if not isinstance(value, str):
        return None
    return "".join(
        c if ord(c) >= 32 and ord(c) != 127
        and not 0xD800 <= ord(c) <= 0xDFFF
        and not (0x202A <= ord(c) <= 0x202E)
        and not (0x2066 <= ord(c) <= 0x2069)
        and ord(c) not in (0x200B, 0x200E, 0x200F, 0xFEFF) else " "
        for c in value[:max_len])


def _label(value):
    cleaned = _clean_text(str(value)) or ""
    return (cleaned.replace("\\", "\\\\").replace('"', '\\"')
            .replace("\n", " ").replace("\r", " "))


def _coerce(snapshot):
    """Accept a dashboard_snapshot() or a legacy meter_summary().

    Crafted/duck-typed snapshots are normalized, never trusted:
    only whitelisted scalar fields survive (a spread of arbitrary
    keys once let a crafted snapshot carry huge/non-serializable
    values into /api/snapshot and 500 it), strings are bounded and
    bidi-cleaned, numbers finite, timeline/attestation rows
    normalized field by field. Missing tables degrade to empty
    defaults instead of crashing the dashboard or /metrics.
    """
    if not isinstance(snapshot, dict):
        snapshot = {}
    raw_branches = snapshot.get("branches")
    if not isinstance(raw_branches, dict):
        raw_branches = {}
    branches = {}
    for n, m in islice(raw_branches.items(), MAX_SNAPSHOT_BRANCHES):
        name = _clean_text(n) if isinstance(n, str) else None
        if not name or name in branches:
            continue  # truncation collisions never overwrite a row
        m = m if isinstance(m, dict) else {}
        timeline = m.get("timeline")
        steps = []
        if isinstance(timeline, list):
            for raw in timeline[-MAX_SNAPSHOT_TIMELINE:]:
                if not isinstance(raw, dict):
                    continue
                steps.append({
                    "label": _clean_text(raw.get("label"), 200) or "",
                    "point": _clean_text(raw.get("point"), 200) or "",
                    "code": raw.get("code")
                    if isinstance(raw.get("code"), int)
                    and not isinstance(raw.get("code"), bool) else None,
                    "committed": raw.get("committed") is True,
                    "rolled_back": raw.get("rolled_back") is True,
                    "error": raw.get("error") is True})
        attest = m.get("attestation")
        attest = attest if isinstance(attest, dict) else {}
        digest = attest.get("timeline_digest")
        branches[name] = {
            "execs": max(0, _int(m.get("execs"))),
            "input_bytes": max(0, _int(m.get("input_bytes"))),
            "output_bytes": max(0, _int(m.get("output_bytes"))),
            "wall_seconds": max(0.0, _num(m.get("wall_seconds"))),
            "egress": _clean_text(m.get("egress"), 64) or "off",
            "state": _clean_text(m.get("state"), 64) or "running",
            "verified": m.get("verified") is True,
            "ttl_left": _num(m.get("ttl_left"), None)
            if m.get("ttl_left") is not None else None,
            "last_code": m.get("last_code")
            if isinstance(m.get("last_code"), int)
            and not isinstance(m.get("last_code"), bool) else None,
            "machine": _clean_text(m.get("machine"), 512),
            "point": _clean_text(m.get("point"), 512),
            "parent": _clean_text(m.get("parent")),
            "network": _clean_text(m.get("network")),
            "age_seconds": max(0.0, _num(m.get("age_seconds"))),
            "idle_seconds": max(0.0, _num(m.get("idle_seconds"))),
            "timeline": steps,
            "attestation": {
                "timeline_digest": digest
                if isinstance(digest, str) and len(digest) == 64
                and all(c in "0123456789abcdef" for c in digest)
                else "0" * 64,
                # Missing verdict is NOT verified (was: default
                # True, and a crafted dict without the key crashed
                # the attestation endpoint with KeyError).
                "chain_verified": attest.get("chain_verified") is True,
                "steps": max(0, _int(attest.get("steps")))}}
    by_egress, by_state = {}, {}
    for m in branches.values():
        by_egress[m["egress"]] = by_egress.get(m["egress"], 0) + 1
        by_state[m["state"]] = by_state.get(m["state"], 0) + 1
    totals = snapshot.get("timeline")
    totals = totals if isinstance(totals, dict) else {}
    events = snapshot.get("events")
    clean_events = []
    if isinstance(events, list):
        for event in events[:MAX_SNAPSHOT_EVENTS]:
            if not isinstance(event, dict):
                continue
            detail = event.get("detail")
            clean_events.append({
                "seq": max(0, _int(event.get("seq"))),
                "kind": _clean_text(event.get("kind"), 64) or "",
                "branch": _clean_text(event.get("branch"), 200),
                "at": _num(event.get("at")),
                "wall": _num(event.get("wall")),
                "detail": {str(k)[:64]: _clean_text(v, 256)
                           if isinstance(v, str) else _num(v, None)
                           if isinstance(v, (int, float))
                           and not isinstance(v, bool) else None
                           for k, v in islice(detail.items(), 32)}
                if isinstance(detail, dict) else {}})
    return {
        "generated_at": _num(snapshot.get("generated_at")),
        "branch_count": len(raw_branches),
        "execs": max(0, _int(snapshot.get("execs"))),
        "input_bytes": max(0, _int(snapshot.get("input_bytes"))),
        "output_bytes": max(0, _int(snapshot.get("output_bytes"))),
        "wall_seconds": max(0.0, _num(snapshot.get("wall_seconds"))),
        "branches": branches, "by_egress": by_egress,
        "by_state": by_state,
        "verified_count": sum(1 for m in branches.values()
                              if m.get("verified")),
        "timeline": {
            "committed": max(0, _int(totals.get("committed"))),
            "rolled_back": max(0, _int(totals.get("rolled_back"))),
            "steps": max(0, _int(totals.get("steps")))},
        "events": clean_events,
        "event_seq": max(0, _int(snapshot.get("event_seq"))),
        "note": _clean_text(snapshot.get("note"), 256)}


def prometheus(snapshot):
    """Prometheus text exposition from a dashboard_snapshot()
    (a legacy meter_summary() is coerced)."""
    snapshot = _coerce(snapshot)
    lines = []

    def gauge(name, value, labels=None):
        lab = ""
        if labels:
            lab = "{" + ",".join(
                f'{k}="{_label(v)}"' for k, v in sorted(labels.items())) + "}"
        number = _num(value)
        # Counts/counters/bytes are never negative; a crafted
        # snapshot must not emit a negative counter (Prometheus
        # treats it as a reset and rates go nonsense). ttl_left is
        # the one legitimately-negative gauge (expired branch).
        if not name.endswith("ttl_left_seconds"):
            number = max(0, number)
        lines.append(f"{name}{lab} {number}")

    lines.append("# TYPE branchbox_branches gauge")
    gauge("branchbox_branches", snapshot.get("branch_count", 0))
    gauge("branchbox_branches_verified", snapshot.get("verified_count", 0))
    for egress, n in sorted(snapshot["by_egress"].items(), key=lambda kv: str(kv[0])):
        gauge("branchbox_branches_by_egress", n, {"egress": egress})
    for state, n in sorted(snapshot["by_state"].items(), key=lambda kv: str(kv[0])):
        gauge("branchbox_branches_by_state", n, {"state": state})
    lines.append("# TYPE branchbox_execs_total counter")
    gauge("branchbox_execs_total", snapshot.get("execs", 0))
    gauge("branchbox_input_bytes_total", snapshot.get("input_bytes", 0))
    gauge("branchbox_output_bytes_total", snapshot.get("output_bytes", 0))
    gauge("branchbox_wall_seconds_total", snapshot.get("wall_seconds", 0))
    timeline = snapshot.get("timeline") or {}
    gauge("branchbox_timeline_steps_total", timeline.get("steps", 0))
    gauge("branchbox_timeline_committed_total",
          timeline.get("committed", 0))
    gauge("branchbox_timeline_rolled_back_total",
          timeline.get("rolled_back", 0))
    gauge("branchbox_events_total", snapshot.get("event_seq", 0))
    for name, m in sorted(snapshot["branches"].items()):
        base = {"branch": name, "egress": m.get("egress", ""),
                "state": m.get("state", "")}
        gauge("branchbox_branch_execs", m.get("execs", 0), base)
        gauge("branchbox_branch_wall_seconds", m.get("wall_seconds", 0), base)
        gauge("branchbox_branch_input_bytes", m.get("input_bytes", 0), base)
        gauge("branchbox_branch_output_bytes", m.get("output_bytes", 0), base)
        gauge("branchbox_branch_verified", 1 if m.get("verified") else 0, base)
        attest = m.get("attestation") or {}
        gauge("branchbox_branch_timeline_steps",
              attest.get("steps", 0), base)
        gauge("branchbox_branch_attestation_verified",
              1 if attest.get("chain_verified") else 0, base)
        if m.get("ttl_left") is not None:
            gauge("branchbox_branch_ttl_left_seconds", m["ttl_left"], base)
    return "\n".join(lines) + "\n"


def _svg_bars(title, items, colors=None):
    """Horizontal bar chart; items = [(label, value)]. Values are
    numbers from metering; labels are escaped."""
    items = [(str(k), max(0.0, float(_num(v)))) for k, v in items]
    peak = max((v for _, v in items), default=0.0) or 1.0
    width, row_h = 520, 22
    height = max(row_h, row_h * len(items)) + 28
    parts = [f'<svg viewBox="0 0 {width} {height}" role="img" '
             f'aria-label="{html.escape(title)}" class="chart">',
             f'<text x="0" y="16" class="ct">{html.escape(title)}</text>']
    if not items:
        parts.append('<text x="0" y="40" class="cl">no branches</text>')
    for i, (label, value) in enumerate(items):
        y = 28 + i * row_h
        bar = max(0.0, (width - 210) * value / peak)
        color = (colors or {}).get(label, "#455a64")
        shown = int(value) if value == int(value) else round(value, 3)
        parts.append(
            f'<text x="0" y="{y + 13}" class="cl">'
            f'{html.escape(label[:28])}</text>'
            f'<rect x="150" y="{y}" width="{bar:.1f}" height="14" '
            f'fill="{color}"></rect>'
            f'<text x="{156 + bar:.1f}" y="{y + 13}" class="cl">'
            f'{shown}</text>')
    parts.append("</svg>")
    return "".join(parts)


def dashboard_html(snapshot):
    snapshot = _coerce(snapshot)
    branches = snapshot["branches"]
    cards = "".join(
        f'<div class="card"><div class="k">{html.escape(k)}</div>'
        f'<div class="v" id="kpi-{html.escape(k)}">{html.escape(str(v))}'
        f"</div></div>"
        for k, v in [
            ("branches", _int(snapshot.get("branch_count"))),
            ("verified", _int(snapshot.get("verified_count"))),
            ("execs", _int(snapshot.get("execs"))),
            ("wall s", _num(snapshot.get("wall_seconds"))),
            ("in bytes", _int(snapshot.get("input_bytes"))),
            ("out bytes", _int(snapshot.get("output_bytes"))),
            ("committed", _int((snapshot.get("timeline") or {}).get("committed"))),
            ("rolled back", _int((snapshot.get("timeline") or {}).get("rolled_back"))),
        ])
    charts = (
        _svg_bars("branches by egress",
                  sorted(snapshot["by_egress"].items(), key=lambda kv: str(kv[0])), EGRESS_COLORS)
        + _svg_bars("branches by state",
                    sorted(snapshot["by_state"].items(), key=lambda kv: str(kv[0])), STATE_COLORS)
        + _svg_bars("execs per branch",
                    [(n, m.get("execs", 0))
                     for n, m in sorted(branches.items(), key=lambda kv: str(kv[0]))])
        + _svg_bars("wall seconds per branch",
                    [(n, m.get("wall_seconds", 0))
                     for n, m in sorted(branches.items(), key=lambda kv: str(kv[0]))])
        + _svg_bars("output bytes per branch",
                    [(n, m.get("output_bytes", 0))
                     for n, m in sorted(branches.items(), key=lambda kv: str(kv[0]))]))
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(n))}</td>"
        f"<td>{html.escape(str(m.get('state', '')))}</td>"
        f"<td>{html.escape(str(m.get('egress', '')))}</td>"
        f"<td>{html.escape(str(m.get('parent') or '-'))}</td>"
        f"<td>{html.escape(str(m.get('network') or '-'))}</td>"
        f"<td>{_int(m.get('execs'))}</td><td>{_num(m.get('wall_seconds'))}</td>"
        f"<td>{_int(m.get('input_bytes'))}</td>"
        f"<td>{_int(m.get('output_bytes'))}</td>"
        f"<td>{'yes' if m.get('verified') else 'no'}</td>"
        f"<td>{'-' if m.get('ttl_left') is None else _num(m.get('ttl_left'))}</td>"
        f"<td>{_num(m.get('idle_seconds'))}</td>"
        f"<td>{'-' if m.get('last_code') is None else _int(m.get('last_code'))}</td></tr>"
        for n, m in sorted(branches.items(), key=lambda kv: str(kv[0])))
    timeline_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(n))}</td>"
        f"<td>{html.escape(str(s.get('label', '')))}</td>"
        f"<td>{html.escape(str(s.get('point', '')))}</td>"
        f"<td>{'-' if s.get('code') is None else _int(s.get('code'))}</td>"
        f"<td>{'committed' if s.get('committed') else 'not committed'}"
        f"{' · rolled back' if s.get('rolled_back') else ''}"
        f"{' · error' if s.get('error') else ''}</td></tr>"
        for n, m in sorted(branches.items(), key=lambda kv: str(kv[0]))
        for s in (m.get("timeline") or []) if isinstance(s, dict))
    attest_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(n))}</td>"
        f"<td>{html.escape(str(m.get('egress', '')))}</td>"
        f"<td>{_int((m.get('attestation') or {}).get('steps'))}</td>"
        f"<td><code>{html.escape(str((m.get('attestation') or {}).get('timeline_digest', ''))[:16])}"
        f"…</code></td>"
        f"<td>{'chain verified' if (m.get('attestation') or {}).get('chain_verified') else 'CHAIN BROKEN'}</td></tr>"
        for n, m in sorted(branches.items(), key=lambda kv: str(kv[0])))
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Branchbox dashboard</title><style>
body{{font-family:system-ui,sans-serif;margin:1.2rem;background:#0b0e14;color:#e6edf3}}
h1{{font-size:1.3rem}}h2{{font-size:1rem;margin-top:1.4rem}}
.cards{{display:flex;flex-wrap:wrap;gap:.6rem}}
.card{{background:#151a24;border:1px solid #2a3348;border-radius:.5rem;padding:.6rem .9rem;min-width:6.5rem}}
.k{{font-size:.72rem;text-transform:uppercase;color:#8b98b8}}.v{{font-size:1.35rem}}
table{{border-collapse:collapse;width:100%;font-size:.85rem}}
td,th{{border-bottom:1px solid #2a3348;padding:.3rem .45rem;text-align:left}}
.chart{{width:min(520px,100%);height:auto;background:#151a24;border:1px solid #2a3348;border-radius:.5rem;margin:.3rem}}
.ct{{fill:#e6edf3;font-size:13px;font-weight:600}}.cl{{fill:#c9d4e8;font-size:11px}}
#events{{background:#0f141f;border:1px solid #2a3348;border-radius:.5rem;padding:.6rem;height:12rem;overflow:auto;font-family:ui-monospace,monospace;font-size:.78rem;white-space:pre-wrap}}
.note{{color:#8b98b8;font-size:.8rem}}
</style></head><body>
<h1>Branchbox</h1>
<p class="note">local metering, not cluster billing · read-only ·
live events below · <span id="live">connecting…</span></p>
<div class="cards">{cards}</div>
<h2>Metrics</h2><div>{charts}</div>
<h2>Branches</h2>
<table><tr><th>branch</th><th>state</th><th>egress</th><th>parent</th>
<th>network</th><th>execs</th><th>wall s</th><th>in B</th><th>out B</th>
<th>verified</th><th>ttl left</th><th>idle s</th><th>last code</th></tr>
{rows}</table>
<h2>Transactional timeline</h2>
<table><tr><th>branch</th><th>label</th><th>point</th><th>code</th>
<th>outcome</th></tr>{timeline_rows}</table>
<h2>Attestation</h2>
<table><tr><th>branch</th><th>egress</th><th>steps</th>
<th>timeline digest</th><th>chain</th></tr>{attest_rows}</table>
<h2>Live events</h2><div id="events"></div>
<script>
"use strict";
const box=document.getElementById("events"),live=document.getElementById("live");
let token=sessionStorage.getItem("branchbox-token")||"";
function line(text){{const d=document.createElement("div");
d.textContent=text;box.appendChild(d);
while(box.children.length>300)box.removeChild(box.firstChild);
box.scrollTop=box.scrollHeight;}}
async function stream(){{
 for(;;){{
  try{{
   const r=await fetch("/api/events/stream",
     {{headers:token?{{Authorization:"Bearer "+token}}:{{}}}});
   if(r.status===401){{token=prompt("dashboard token")||"";
     sessionStorage.setItem("branchbox-token",token);continue;}}
   if(!r.ok||!r.body)throw new Error("stream "+r.status);
   live.textContent="live";
   const reader=r.body.getReader(),dec=new TextDecoder();let buf="";
   for(;;){{const{{done,value}}=await reader.read();if(done)break;
     buf+=dec.decode(value,{{stream:true}});
     let i;while((i=buf.indexOf("\\n\\n"))>=0){{
       const frame=buf.slice(0,i);buf=buf.slice(i+2);
       for(const ln of frame.split("\\n"))
         if(ln.startsWith("data: "))line(ln.slice(6));}}}}
  }}catch(e){{live.textContent="reconnecting…";}}
  await new Promise(res=>setTimeout(res,1500));
 }}
}}
stream();
</script></body></html>"""


def _snapshot(box):
    if hasattr(box, "dashboard_snapshot"):
        # Coerced like every other surface: /api/snapshot once
        # served the raw dict, so a crafted snapshot's arbitrary
        # keys/values reached JSON verbatim (or 500'd it).
        return _coerce(box.dashboard_snapshot())
    summary = box.meter_summary()  # duck-typed boxes in tests/tools
    if not isinstance(summary, dict):
        summary = {}
    summary = {**summary,
               "branch_count": _int(summary.get("branch_count")),
               "execs": _int(summary.get("execs")),
               "input_bytes": _int(summary.get("input_bytes")),
               "output_bytes": _int(summary.get("output_bytes")),
               "wall_seconds": _num(summary.get("wall_seconds")),
               "branches": summary.get("branches")
               if isinstance(summary.get("branches"), dict) else {}}
    return _coerce({"generated_at": round(time.time(), 3),
            "branch_count": summary["branch_count"],
            "execs": summary["execs"],
            "input_bytes": summary["input_bytes"],
            "output_bytes": summary["output_bytes"],
            "wall_seconds": summary["wall_seconds"],
            "verified_count": sum(
                1 for m in summary["branches"].values()
                if isinstance(m, dict) and m.get("verified")),
            "by_egress": {}, "by_state": {},
            "timeline": {"committed": 0, "rolled_back": 0, "steps": 0},
            "branches": {n: {**(m if isinstance(m, dict) else {}),
                             "parent": m.get("parent")
                             if isinstance(m, dict) else None,
                             "network": None, "age_seconds": 0,
                             "idle_seconds": 0, "timeline": [],
                             "attestation": {"timeline_digest": "0" * 64,
                                             "chain_verified": False,
                                             "steps": 0}}
                         for n, m in islice(summary["branches"].items(),
                                                MAX_SNAPSHOT_BRANCHES)},
            "events": [], "event_seq": 0,
            "note": summary.get("note", "")})


def make_server(box, host="127.0.0.1", port=0, token=None,
                max_connections=MAX_CONNECTIONS):
    if not isinstance(host, str) or not host:
        raise ValueError("host must be a non-empty string")
    if isinstance(port, bool) or not isinstance(port, int) \
            or not 0 <= port <= 65535:
        raise ValueError("port must be an int in 0..65535")
    if not _is_loopback(host) and not token:
        raise ValueError("non-loopback dashboard bind requires token=")
    if not _is_loopback(host):
        # The token is a bearer credential and this server speaks
        # plain HTTP: off-loopback it crosses the wire in clear text.
        # Warn loudly; put a TLS terminator / SSH tunnel in front.
        warnings.warn(
            f"branchbox dashboard bound to non-loopback {host} over "
            "plain HTTP: the bearer token and branch data cross the "
            "network unencrypted -- front it with TLS or an SSH "
            "tunnel, or bind loopback", UserWarning, stacklevel=2)
    if token is not None and (not isinstance(token, str) or len(token) < 16
                              or len(token) > 512
                              or any(not 33 <= ord(c) <= 126
                                     for c in token)):
        # ASCII printable only: the Authorization header is read
        # latin-1, so a non-ASCII token could never match and the
        # operator would be locked out of their own dashboard.
        raise ValueError("token must be 16..512 ASCII printable "
                         "characters without whitespace")
    stream_slots = threading.BoundedSemaphore(MAX_STREAM_CLIENTS)
    loopback_bind = _is_loopback(host)

    class H(BaseHTTPRequestHandler):
        timeout = 30
        server_version = "branchbox-dashboard"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _headers(self, code, ctype, length=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            if length is not None:
                self.send_header("Content-Length", str(length))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Permissions-Policy",
                             "camera=(), microphone=(), geolocation=()")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; "
                "script-src 'unsafe-inline'; connect-src 'self'; "
                "frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()

        def _send(self, code, body, ctype, head=False):
            data = body.encode() if isinstance(body, str) else body
            self._headers(code, ctype, len(data))
            if not head:
                self.wfile.write(data)

        def _json(self, code, obj, head=False):
            self._send(code, json.dumps(obj, sort_keys=True),
                       "application/json", head=head)

        def _guard(self):
            """Auth + anti-rebinding. Returns True when allowed."""
            host_hdr = self.headers.get("Host", "")
            if loopback_bind and not _is_loopback(_host_only(host_hdr)):
                self._json(403, {"error": "host not allowed"})
                return False
            origin = self.headers.get("Origin")
            if origin:
                ohost = urlsplit(origin).netloc
                if ohost.lower() != host_hdr.lower():
                    self._json(403, {"error": "origin not allowed"})
                    return False
            if token:
                # Compare as bytes: compare_digest(str, str) raises on
                # non-ASCII, and a crafted Authorization header must be
                # a clean 401, not a crashed handler thread.
                auth = self.headers.get("Authorization", "")
                if not secrets.compare_digest(
                        auth.encode("latin-1", "replace"),
                        f"Bearer {token}".encode()):
                    self._json(401, {"error": "unauthorized"})
                    return False
            return True

        def _int_param(self, query, name, default, lo, hi):
            raw = query.get(name, [None])[0]
            if raw is None:
                return default
            if not re.fullmatch(r"-?[0-9]{1,18}", raw or ""):
                return None
            value = int(raw)
            return value if lo <= value <= hi else None

        def do_GET(self):
            self._handle(head=False)

        def do_HEAD(self):
            self._handle(head=True)

        def _handle(self, head):
            if not self._guard():
                return
            split = urlsplit(self.path)
            path, query = split.path, parse_qs(split.query)
            try:
                if path == "/healthz":
                    return self._json(200, {"ok": True}, head=head)
                if path == "/api/events/stream":
                    if head:
                        return self._send(200, "", "text/event-stream",
                                          head=True)
                    return self._stream(query)
                if path == "/api/events":
                    since = self._int_param(query, "since", 0, 0, 10 ** 12)
                    limit = self._int_param(query, "limit", 200, 1, 1000)
                    if since is None or limit is None:
                        return self._json(400, {"error": "bad since/limit"})
                    events = (box.events(since=since, limit=limit)
                              if hasattr(box, "events") else [])
                    # Normalized like snapshot events: crafted
                    # non-serializable rows degrade, never 500.
                    events = _coerce({"events": events})["events"] \
                        if isinstance(events, list) else []
                    return self._json(200, {"events": events[:limit]},
                                      head=head)
                snapshot = _snapshot(box)
                if path == "/":
                    return self._send(200, dashboard_html(snapshot),
                                      "text/html; charset=utf-8", head=head)
                if path == "/api/snapshot":
                    return self._json(200, snapshot, head=head)
                if path == "/api/branches":
                    summary = _coerce(box.meter_summary()
                                      if hasattr(box, "meter_summary")
                                      else snapshot)
                    return self._json(200, {
                        "branches": summary["branches"],
                        "branch_count": summary["branch_count"],
                        "execs": _num(summary.get("execs")),
                        "input_bytes": _num(summary.get("input_bytes")),
                        "output_bytes": _num(
                            summary.get("output_bytes")),
                        "wall_seconds": _num(
                            summary.get("wall_seconds")),
                        "note": "local metering only, not cluster "
                                "billing"}, head=head)
                if path == "/api/timeline":
                    steps = [{"branch": n, **s}
                             for n, m in sorted(snapshot["branches"].items(), key=lambda kv: str(kv[0]))
                             for s in m["timeline"]]
                    return self._json(200, {"timeline": steps,
                                            "totals": snapshot["timeline"]},
                                      head=head)
                if path == "/metrics":
                    return self._send(200, prometheus(snapshot),
                                      "text/plain; version=0.0.4", head=head)
                for prefix in ("/api/branches/", "/api/attestation/"):
                    if path.startswith(prefix):
                        name = unquote(path[len(prefix):])
                        if not name or len(name) > 200 or "/" in name:
                            return self._json(404, {"error": "not found"})
                        branch = snapshot["branches"].get(name)
                        if branch is None:
                            return self._json(404, {"error": "not found"})
                        if prefix.endswith("attestation/"):
                            live = box.branches.get(name) \
                                if hasattr(box, "branches") else None
                            bundle = (box.attestation(live) if live is not None
                                      else branch["attestation"])
                            if not isinstance(bundle, dict):
                                bundle = branch["attestation"]
                            # Whitelist like every other surface: a
                            # crafted box.attestation() must not ride
                            # arbitrary keys/values (or non-JSON) out.
                            clean = {}
                            for k in ("version", "branch", "machine",
                                      "point", "parent", "egress",
                                      "marker_sha256", "network",
                                      "state", "timeline_digest"):
                                v = bundle.get(k)
                                clean[k] = _clean_text(v, 512) \
                                    if isinstance(v, str) else None
                            clean["version"] = _int(bundle.get("version"))
                            clean["execs"] = max(0, _int(bundle.get("execs")))
                            clean["verified"] = bundle.get("verified") is True
                            # Timeline is part of the verifiable
                            # bundle: keep it, bounded and JSON-safe
                            # per step, or verify_attestation on the
                            # served bundle could never pass.
                            steps = []
                            raw_steps = bundle.get("timeline")
                            if isinstance(raw_steps, list):
                                for step in raw_steps[:10000]:
                                    if not isinstance(step, dict) \
                                            or len(step) > 64:
                                        steps.append(
                                            {"invalid_step": "malformed"})
                                        continue
                                    try:
                                        encoded = json.dumps(
                                            step, sort_keys=True,
                                            allow_nan=False)
                                        encoded.encode("utf-8")
                                    except (TypeError, ValueError,
                                            RecursionError,
                                            UnicodeEncodeError):
                                        steps.append(
                                            {"invalid_step":
                                             "unserialisable"})
                                        continue
                                    steps.append(
                                        dict(step)
                                        if len(encoded) <= 65536 else
                                        {"invalid_step": "oversized"})
                            clean["timeline"] = steps
                            return self._json(
                                200, {**clean, "chain_verified":
                                      branch["attestation"]
                                      ["chain_verified"]}, head=head)
                        return self._json(200, {"branch": name, **branch},
                                          head=head)
                return self._json(404, {"error": "not found"}, head=head)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception:
                try:
                    self._json(500, {"error": "internal"})
                except Exception:
                    pass

        def _stream(self, query):
            since = self._int_param(query, "since", None, 0, 10 ** 12)
            if since is None and "since" in query:
                return self._json(400, {"error": "bad since"})
            if since is None:
                last = self.headers.get("Last-Event-ID", "")
                if last and not re.fullmatch(r"[0-9]{1,18}", last):
                    return self._json(400, {"error": "bad Last-Event-ID"})
                since = int(last) if last else 0
            once = query.get("once", ["0"])[0] == "1"
            if not stream_slots.acquire(blocking=False):
                return self._json(503, {"error": "too many stream clients"})
            try:
                self._headers(200, "text/event-stream")
                self.connection.settimeout(10)  # backpressure: drop slow SSE clients instead of blocking a thread forever

                def emit(event):
                    if not isinstance(event, dict):
                        event = {"seq": since, "kind": "malformed"}
                    payload = json.dumps(event, sort_keys=True,
                                         default=str)
                    if len(payload) > 8192:  # bounded frame, keep valid JSON
                        payload = json.dumps({"seq": _int(event.get("seq")), "kind": "truncated"}, sort_keys=True)
                    kind = re.sub(r"[^A-Za-z0-9_.-]", "_",
                                  str(event.get("kind", "event")))[:64]
                    frame = (f"id: {_int(event.get('seq'))}\n"
                             f"event: {kind}\n"
                             f"data: {payload}\n\n")
                    self.wfile.write(frame.encode())
                    self.wfile.flush()

                deadline = time.monotonic() + 3600  # recycle hourly
                last_beat = time.monotonic()
                while True:
                    try:
                        events = (box.events(since=since, limit=200)
                                  if hasattr(box, "events") else [])
                    except Exception:
                        return  # journal broke: close, never spin/crash
                    # Normalized like /api/events: a crafted journal
                    # row (huge/circular/non-JSON) must not blow up
                    # frame construction or leak arbitrary keys.
                    events = _coerce({"events": events})["events"] \
                        if isinstance(events, list) else []
                    for event in events[:200]:
                        seq = _int(event.get("seq"), since)
                        if seq <= since:
                            continue  # crafted journal: never re-emit
                        emit(event)
                        since = seq
                    if once:
                        return
                    now = time.monotonic()
                    if now - last_beat >= 15:
                        self.wfile.write(b": heartbeat\n\n")
                        self.wfile.flush()
                        last_beat = now
                    if now >= deadline:
                        return
                    time.sleep(0.25)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                stream_slots.release()

        def _readonly(self):
            if not self._guard():
                return
            body = b'{"error":"read-only"}'
            self.send_response(405)
            self.send_header("Allow", "GET, HEAD")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Permissions-Policy",
                             "camera=(), microphone=(), geolocation=()")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; frame-ancestors 'none'; "
                "base-uri 'none'")
            self.end_headers()
            self.wfile.write(body)

        # Every non-GET/HEAD verb is the same clean 405 -- including
        # OPTIONS/TRACE/CONNECT, which must not fall through to the
        # stdlib 501 page.
        do_POST = do_PUT = do_DELETE = do_PATCH = _readonly
        do_OPTIONS = do_TRACE = do_CONNECT = _readonly

    if ":" in host:  # IPv6 literal (validated loopback/token above)
        server_cls = type("_BoundedV6", (_BoundedThreadingHTTPServer,),
                          {"address_family": socket.AF_INET6})
        return server_cls((host, port, 0, 0), H,
                          max_connections=max_connections)
    return _BoundedThreadingHTTPServer(
        (host, port), H, max_connections=max_connections)


def serve(box, host="127.0.0.1", port=8765, token=None):
    srv = make_server(box, host, port, token)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
