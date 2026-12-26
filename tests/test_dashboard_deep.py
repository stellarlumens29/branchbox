"""Deep dashboard: snapshot, timeline, attestation, SSE live stream,
metrics charts, and the security audit surface (fake plane)."""
import http.client
import json
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from branchbox import Branchbox
from branchbox.server import dashboard_html, make_server, prometheus
from virtax import connect
from virtax.testing import InMemoryControl

TOKEN = "test-token-0123456789abcdef"


def handler(machine, command, stdin=b""):
    if command and command[0] == "fail":
        return (3, b"boom", b"")
    return (0, b"ok", b"")


def make():
    control = InMemoryControl(exec_handler=handler)
    box = Branchbox(connect(transport=control))
    sandbox = box.sandbox("docker.io/library/python:3.12-slim",
                          command=["sleep", "infinity"])
    branches = box.fork(box.checkpoint(sandbox), 3,
                        egresses=["off", "allowlist", "open"],
                        allow=["203.0.113.0/24"])
    box.run(branches[0], ["true"])
    box.run_transactional(branches[0], ["true"], label="step-ok")
    txn = box.run_transactional(branches[1], ["fail"], label="<script>x</script>")
    return box, branches, txn.branch


class SnapshotTest(unittest.TestCase):
    def test_snapshot_aggregates_timeline_attestation(self):
        box, branches, rolled = make()
        snap = box.dashboard_snapshot()
        self.assertEqual(snap["branch_count"], 3)
        self.assertEqual(snap["by_egress"],
                         {"off": 1, "allowlist": 1, "open": 1})
        self.assertEqual(snap["timeline"]["committed"], 1)
        self.assertEqual(snap["timeline"]["rolled_back"], 1)
        for m in snap["branches"].values():
            self.assertTrue(m["attestation"]["chain_verified"])
            self.assertEqual(len(m["attestation"]["timeline_digest"]), 64)
        json.dumps(snap)  # JSON-safe end to end

    def test_event_journal_kinds_and_no_secrets(self):
        box, branches, _ = make()
        kinds = [e["kind"] for e in box.events()]
        self.assertIn("branch.registered", kinds)
        self.assertIn("exec.finished", kinds)
        seqs = [e["seq"] for e in box.events()]
        self.assertEqual(seqs, sorted(seqs))
        self.assertEqual(box.events(since=seqs[-1]), [])
        with self.assertRaises(ValueError):
            box.events(since=-1)
        blob = json.dumps(box.events())
        self.assertNotIn("sleep", blob)  # commands never journalled

    def test_egress_change_and_discard_events(self):
        box, branches, _ = make()
        box.set_egress(branches[2], "off")
        box.discard(branches[2], force=True)
        kinds = [(e["kind"], e["detail"]) for e in box.events()]
        self.assertIn(("branch.egress_changed",
                       {"from": "open", "to": "off"}), kinds)
        self.assertIn("branch.discarded", [k for k, _ in kinds])

    def test_malformed_timeline_never_crashes_snapshot(self):
        box, branches, _ = make()
        branches[0].timeline = ["junk", {"label": 5, "code": "x",
                                         "committed": 1}, None]
        snap = box.dashboard_snapshot()
        steps = snap["branches"][branches[0].name]["timeline"]
        self.assertEqual(len(steps), 1)
        self.assertIsNone(steps[0]["code"])

    def test_html_escapes_branch_controlled_strings(self):
        box, _, _ = make()
        page = dashboard_html(box.dashboard_snapshot())
        self.assertNotIn("<script>x</script>", page)
        self.assertIn("&lt;script&gt;", page)
        for panel in ("Metrics", "Branches", "Transactional timeline",
                      "Attestation", "Live events",
                      "branches by egress", "execs per branch"):
            self.assertIn(panel, page)
        self.assertIn("<svg", page)

    def test_prometheus_deep_and_label_escaping(self):
        box, _, _ = make()
        text = prometheus(box.dashboard_snapshot())
        for metric in ("branchbox_branches_by_egress",
                       "branchbox_timeline_rolled_back_total",
                       "branchbox_branch_attestation_verified",
                       "branchbox_events_total"):
            self.assertIn(metric, text)
        legacy = prometheus(box.meter_summary())  # back-compat coercion
        self.assertIn("branchbox_branches 3", legacy)


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.box, self.branches, _ = make()
        self.srv = make_server(self.box, token=TOKEN)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever,
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, method, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path,
                     headers={"Authorization": f"Bearer {TOKEN}",
                              **(headers or {})})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), body

    def test_auth_required_everywhere_incl_stream(self):
        for path in ("/", "/api/snapshot", "/api/events",
                     "/api/events/stream?once=1", "/metrics"):
            conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                              timeout=5)
            conn.request("GET", path)
            self.assertEqual(conn.getresponse().status, 401, path)
            conn.close()
        # token in query string is NOT accepted
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", f"/api/snapshot?token={TOKEN}")
        self.assertEqual(conn.getresponse().status, 401)
        conn.close()

    def test_dns_rebinding_host_and_origin_refused(self):
        status, _, _ = self.req("GET", "/", {"Host": "evil.example.com"})
        self.assertEqual(status, 403)
        status, _, _ = self.req(
            "GET", "/", {"Origin": "http://evil.example.com"})
        self.assertEqual(status, 403)

    def test_endpoints_and_security_headers(self):
        status, headers, body = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("frame-ancestors 'none'",
                      headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["Cache-Control"], "no-store")
        status, _, body = self.req("GET", "/api/snapshot")
        snap = json.loads(body)
        self.assertEqual(snap["branch_count"], 3)
        name = self.branches[0].name
        status, _, body = self.req("GET", f"/api/branches/{name}")
        self.assertEqual(json.loads(body)["branch"], name)
        status, _, body = self.req("GET", f"/api/attestation/{name}")
        bundle = json.loads(body)
        self.assertTrue(bundle["chain_verified"])
        self.assertTrue(Branchbox.verify_attestation(bundle))
        status, _, body = self.req("GET", "/api/timeline")
        self.assertEqual(json.loads(body)["totals"]["steps"], 2)
        status, _, _ = self.req("GET", "/api/branches/nope")
        self.assertEqual(status, 404)
        status, _, _ = self.req("GET", "/api/branches/..%2F..%2Fetc")
        self.assertEqual(status, 404)
        status, _, _ = self.req("GET", "/api/events?since=abc")
        self.assertEqual(status, 400)
        status, _, _ = self.req("GET", "/api/events?limit=99999")
        self.assertEqual(status, 400)

    def test_read_only_methods_and_head(self):
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            status, headers, _ = self.req(method, "/api/branches")
            self.assertEqual(status, 405, method)
            self.assertEqual(headers["Allow"], "GET, HEAD")
        status, headers, body = self.req("HEAD", "/api/snapshot")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertGreater(int(headers["Content-Length"]), 0)

    def test_sse_once_drains_journal_and_resumes(self):
        status, headers, body = self.req("GET", "/api/events/stream?once=1")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "text/event-stream")
        text = body.decode()
        self.assertIn("event: branch.registered", text)
        self.assertIn("event: exec.finished", text)
        last = self.box.events()[-1]["seq"]
        status, _, body = self.req(
            "GET", f"/api/events/stream?once=1&since={last}")
        self.assertEqual(body, b"")
        status, _, body = self.req(
            "GET", "/api/events/stream?once=1",
            {"Last-Event-ID": str(last)})
        self.assertEqual(body, b"")

    def test_non_loopback_requires_token(self):
        with self.assertRaises(ValueError):
            make_server(self.box, host="0.0.0.0")
        with self.assertRaises(ValueError):
            make_server(self.box, token="short")


if __name__ == "__main__":
    unittest.main()
