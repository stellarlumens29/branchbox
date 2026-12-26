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
- SSE clients are bounded (semaphore), heartbeated, resumable via
  Last-Event-ID / ?since=, and ?once=1 drains and closes (tests).
- query params are validated/clamped; no filesystem is ever served,
  so there is no path-traversal surface; errors never leak traces.
"""
from __future__ import annotations

import html
import ipaddress
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

MAX_STREAM_CLIENTS = 32
EGRESS_COLORS = {"off": "#2e7d32", "allowlist": "#1565c0", "open": "#c62828"}
STATE_COLORS = {"running": "#2e7d32", "hibernated": "#6a1b9a"}


def _is_loopback(host):
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _host_only(host_header):
    host = (host_header or "").strip()
    if host.startswith("["):  # [::1]:8765
        return host[1:].split("]", 1)[0]
    return host.rsplit(":", 1)[0] if ":" in host else host


def _label(value):
    return (str(value).replace("\\", "\\\\").replace('"', '\\"')
            .replace("\n", " ").replace("\r", " "))


def _coerce(snapshot):
    """Accept a dashboard_snapshot() or a legacy meter_summary()."""
    if "by_egress" in snapshot:
        return snapshot
    branches = {}
    for n, m in snapshot["branches"].items():
        branches[n] = {**m, "parent": m.get("parent"), "network": None,
                       "age_seconds": 0, "idle_seconds": 0, "timeline": [],
                       "attestation": {"timeline_digest": "0" * 64,
                                       "chain_verified": True, "steps": 0}}
    by_egress, by_state = {}, {}
    for m in branches.values():
        by_egress[m["egress"]] = by_egress.get(m["egress"], 0) + 1
        by_state[m["state"]] = by_state.get(m["state"], 0) + 1
    return {**snapshot, "branches": branches, "by_egress": by_egress,
            "by_state": by_state,
            "verified_count": sum(1 for m in branches.values()
                                  if m.get("verified")),
            "timeline": {"committed": 0, "rolled_back": 0, "steps": 0},
            "events": [], "event_seq": 0}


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
        lines.append(f"{name}{lab} {value}")

    lines.append("# TYPE branchbox_branches gauge")
    gauge("branchbox_branches", snapshot["branch_count"])
    gauge("branchbox_branches_verified", snapshot["verified_count"])
    for egress, n in sorted(snapshot["by_egress"].items()):
        gauge("branchbox_branches_by_egress", n, {"egress": egress})
    for state, n in sorted(snapshot["by_state"].items()):
        gauge("branchbox_branches_by_state", n, {"state": state})
    lines.append("# TYPE branchbox_execs_total counter")
    gauge("branchbox_execs_total", snapshot["execs"])
    gauge("branchbox_input_bytes_total", snapshot["input_bytes"])
    gauge("branchbox_output_bytes_total", snapshot["output_bytes"])
    gauge("branchbox_wall_seconds_total", snapshot["wall_seconds"])
    gauge("branchbox_timeline_steps_total", snapshot["timeline"]["steps"])
    gauge("branchbox_timeline_committed_total",
          snapshot["timeline"]["committed"])
    gauge("branchbox_timeline_rolled_back_total",
          snapshot["timeline"]["rolled_back"])
    gauge("branchbox_events_total", snapshot["event_seq"])
    for name, m in sorted(snapshot["branches"].items()):
        base = {"branch": name, "egress": m["egress"], "state": m["state"]}
        gauge("branchbox_branch_execs", m["execs"], base)
        gauge("branchbox_branch_wall_seconds", m["wall_seconds"], base)
        gauge("branchbox_branch_input_bytes", m["input_bytes"], base)
        gauge("branchbox_branch_output_bytes", m["output_bytes"], base)
        gauge("branchbox_branch_verified", 1 if m["verified"] else 0, base)
        gauge("branchbox_branch_timeline_steps",
              m["attestation"]["steps"], base)
        gauge("branchbox_branch_attestation_verified",
              1 if m["attestation"]["chain_verified"] else 0, base)
        if m["ttl_left"] is not None:
            gauge("branchbox_branch_ttl_left_seconds", m["ttl_left"], base)
    return "\n".join(lines) + "\n"


def _svg_bars(title, items, colors=None):
    """Horizontal bar chart; items = [(label, value)]. Values are
    numbers from metering; labels are escaped."""
    items = [(str(k), float(v)) for k, v in items]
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
            ("branches", snapshot["branch_count"]),
            ("verified", snapshot["verified_count"]),
            ("execs", snapshot["execs"]),
            ("wall s", snapshot["wall_seconds"]),
            ("in bytes", snapshot["input_bytes"]),
            ("out bytes", snapshot["output_bytes"]),
            ("committed", snapshot["timeline"]["committed"]),
            ("rolled back", snapshot["timeline"]["rolled_back"]),
        ])
    charts = (
        _svg_bars("branches by egress",
                  sorted(snapshot["by_egress"].items()), EGRESS_COLORS)
        + _svg_bars("branches by state",
                    sorted(snapshot["by_state"].items()), STATE_COLORS)
        + _svg_bars("execs per branch",
                    [(n, m["execs"]) for n, m in sorted(branches.items())])
        + _svg_bars("wall seconds per branch",
                    [(n, m["wall_seconds"])
                     for n, m in sorted(branches.items())])
        + _svg_bars("output bytes per branch",
                    [(n, m["output_bytes"])
                     for n, m in sorted(branches.items())]))
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(n)}</td><td>{html.escape(m['state'])}</td>"
        f"<td>{html.escape(m['egress'])}</td>"
        f"<td>{html.escape(str(m['parent'] or '-'))}</td>"
        f"<td>{html.escape(str(m['network'] or '-'))}</td>"
        f"<td>{m['execs']}</td><td>{m['wall_seconds']}</td>"
        f"<td>{m['input_bytes']}</td><td>{m['output_bytes']}</td>"
        f"<td>{'yes' if m['verified'] else 'no'}</td>"
        f"<td>{'-' if m['ttl_left'] is None else m['ttl_left']}</td>"
        f"<td>{m['idle_seconds']}</td>"
        f"<td>{'-' if m['last_code'] is None else m['last_code']}</td></tr>"
        for n, m in sorted(branches.items()))
    timeline_rows = "".join(
        "<tr>"
        f"<td>{html.escape(n)}</td><td>{html.escape(s['label'])}</td>"
        f"<td>{html.escape(s['point'])}</td>"
        f"<td>{'-' if s['code'] is None else s['code']}</td>"
        f"<td>{'committed' if s['committed'] else 'not committed'}"
        f"{' · rolled back' if s['rolled_back'] else ''}"
        f"{' · error' if s['error'] else ''}</td></tr>"
        for n, m in sorted(branches.items()) for s in m["timeline"])
    attest_rows = "".join(
        "<tr>"
        f"<td>{html.escape(n)}</td>"
        f"<td>{html.escape(m['egress'])}</td>"
        f"<td>{m['attestation']['steps']}</td>"
        f"<td><code>{html.escape(m['attestation']['timeline_digest'][:16])}"
        f"…</code></td>"
        f"<td>{'chain verified' if m['attestation']['chain_verified'] else 'CHAIN BROKEN'}</td></tr>"
        for n, m in sorted(branches.items()))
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
        return box.dashboard_snapshot()
    summary = box.meter_summary()  # duck-typed boxes in tests/tools
    return {"generated_at": round(time.time(), 3),
            "branch_count": summary["branch_count"],
            "execs": summary["execs"],
            "input_bytes": summary["input_bytes"],
            "output_bytes": summary["output_bytes"],
            "wall_seconds": summary["wall_seconds"],
            "verified_count": sum(1 for m in summary["branches"].values()
                                  if m.get("verified")),
            "by_egress": {}, "by_state": {},
            "timeline": {"committed": 0, "rolled_back": 0, "steps": 0},
            "branches": {n: {**m, "parent": m.get("parent"),
                             "network": None, "age_seconds": 0,
                             "idle_seconds": 0, "timeline": [],
                             "attestation": {"timeline_digest": "0" * 64,
                                             "chain_verified": True,
                                             "steps": 0}}
                         for n, m in summary["branches"].items()},
            "events": [], "event_seq": 0, "note": summary.get("note", "")}


def make_server(box, host="127.0.0.1", port=0, token=None):
    if not _is_loopback(host) and not token:
        raise ValueError("non-loopback dashboard bind requires token=")
    if token is not None and (not isinstance(token, str) or len(token) < 16):
        raise ValueError("token must be a string of at least 16 characters")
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
                if ohost != host_hdr:
                    self._json(403, {"error": "origin not allowed"})
                    return False
            if token:
                auth = self.headers.get("Authorization", "")
                if not secrets.compare_digest(auth, f"Bearer {token}"):
                    self._json(401, {"error": "unauthorized"})
                    return False
            return True

        def _int_param(self, query, name, default, lo, hi):
            raw = query.get(name, [None])[0]
            if raw is None:
                return default
            try:
                value = int(raw)
            except (TypeError, ValueError):
                return None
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
                    return self._json(200, {"events": events}, head=head)
                snapshot = _snapshot(box)
                if path == "/":
                    return self._send(200, dashboard_html(snapshot),
                                      "text/html; charset=utf-8", head=head)
                if path == "/api/snapshot":
                    return self._json(200, snapshot, head=head)
                if path == "/api/branches":
                    return self._json(200, box.meter_summary(), head=head)
                if path == "/api/timeline":
                    steps = [{"branch": n, **s}
                             for n, m in sorted(snapshot["branches"].items())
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
                            return self._json(
                                200, {**bundle, "chain_verified":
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
                since = int(last) if last.isdigit() else 0
            once = query.get("once", ["0"])[0] == "1"
            if not stream_slots.acquire(blocking=False):
                return self._json(503, {"error": "too many stream clients"})
            try:
                self._headers(200, "text/event-stream")
                self.connection.settimeout(None)

                def emit(event):
                    payload = json.dumps(event, sort_keys=True)
                    frame = (f"id: {event['seq']}\nevent: {event['kind']}\n"
                             f"data: {payload}\n\n")
                    self.wfile.write(frame.encode())
                    self.wfile.flush()

                deadline = time.monotonic() + 3600  # recycle hourly
                last_beat = time.monotonic()
                while True:
                    events = (box.events(since=since, limit=200)
                              if hasattr(box, "events") else [])
                    for event in events:
                        emit(event)
                        since = event["seq"]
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
            self.send_response(405)
            self.send_header("Allow", "GET, HEAD")
            self.send_header("Content-Type", "application/json")
            body = b'{"error":"read-only"}'
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_PUT = do_DELETE = do_PATCH = _readonly

    server = ThreadingHTTPServer((host, port), H)
    server.daemon_threads = True
    return server


def serve(box, host="127.0.0.1", port=8765, token=None):
    srv = make_server(box, host, port, token)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
