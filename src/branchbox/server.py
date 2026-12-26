"""Dashboard + metrics + HTTP API for Branchbox (stdlib only).

Loopback by default; non-loopback bind requires a bearer token.
Read-only: no endpoint mutates branches (keep/discard stay in code
behind the review gate, never one HTTP call away from an agent).
"""
from __future__ import annotations
import html, ipaddress, json, secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def _is_loopback(host):
    if host in ("localhost",): return True
    try: return ipaddress.ip_address(host).is_loopback
    except ValueError: return False

def prometheus(summary):
    lines=["# TYPE branchbox_branches gauge",
           f"branchbox_branches {summary['branch_count']}",
           "# TYPE branchbox_execs_total counter",
           f"branchbox_execs_total {summary['execs']}",
           f"branchbox_input_bytes_total {summary['input_bytes']}",
           f"branchbox_output_bytes_total {summary['output_bytes']}",
           f"branchbox_wall_seconds_total {summary['wall_seconds']}"]
    for name,m in sorted(summary["branches"].items()):
        label=name.replace("\\","\\\\").replace('"','\\"').replace("\n"," ")
        lines.append(f'branchbox_branch_execs{{branch="{label}",egress="{m["egress"]}",state="{m["state"]}"}} {m["execs"]}')
    return "\n".join(lines)+"\n"

def dashboard_html(summary):
    rows="".join(
        f"<tr><td>{html.escape(n)}</td><td>{html.escape(m['state'])}</td>"
        f"<td>{html.escape(m['egress'])}</td><td>{m['execs']}</td>"
        f"<td>{m['wall_seconds']}</td><td>{'yes' if m['verified'] else 'no'}</td></tr>"
        for n,m in sorted(summary["branches"].items()))
    return ("<!doctype html><html><head><meta charset=utf-8>"
            "<title>Branchbox</title></head><body><h1>Branchbox</h1>"
            f"<p>{summary['branch_count']} branches · {summary['execs']} execs · "
            "local metering, not cluster billing</p>"
            "<table><tr><th>branch</th><th>state</th><th>egress</th>"
            "<th>execs</th><th>wall s</th><th>verified</th></tr>"
            f"{rows}</table></body></html>")

def make_server(box, host="127.0.0.1", port=0, token=None):
    if not _is_loopback(host) and not token:
        raise ValueError("non-loopback dashboard bind requires token=")
    if token is not None and (not isinstance(token,str) or len(token)<16):
        raise ValueError("token must be a string of at least 16 characters")
    class H(BaseHTTPRequestHandler):
        def log_message(self,*a): pass
        def _send(self,code,body,ctype):
            data=body.encode() if isinstance(body,str) else body
            self.send_response(code)
            self.send_header("Content-Type",ctype)
            self.send_header("Content-Length",str(len(data)))
            self.send_header("X-Content-Type-Options","nosniff")
            self.end_headers(); self.wfile.write(data)
        def do_GET(self):
            if token:
                auth=self.headers.get("Authorization","")
                if not secrets.compare_digest(auth,f"Bearer {token}"):
                    return self._send(401,'{"error":"unauthorized"}',"application/json")
            path=self.path.split("?",1)[0]
            summary=box.meter_summary()
            if path=="/": return self._send(200,dashboard_html(summary),"text/html; charset=utf-8")
            if path=="/api/branches": return self._send(200,json.dumps(summary,sort_keys=True),"application/json")
            if path=="/metrics": return self._send(200,prometheus(summary),"text/plain; version=0.0.4")
            if path=="/healthz": return self._send(200,'{"ok":true}',"application/json")
            return self._send(404,'{"error":"not found"}',"application/json")
        def do_POST(self): self._send(405,'{"error":"read-only"}',"application/json")
        do_PUT=do_DELETE=do_PATCH=do_POST
    return ThreadingHTTPServer((host,port),H)

def serve(box, host="127.0.0.1", port=8765, token=None):
    srv=make_server(box,host,port,token)
    try: srv.serve_forever()
    finally: srv.server_close()
