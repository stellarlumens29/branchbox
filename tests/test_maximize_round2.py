"""Maximize round 2 regressions (categories under 90, honest pass):

claims/docs stale statements, supply-chain non-workflow contract
(verify_dist, MANIFEST, gitignore, CODEOWNERS, dependabot
cooldown, prepared-workflow disclosure), security/code/dashboard/
SDK/containment fixes found by audit: allow= silently ignored
next to open/off, split-deny closure refused, AsyncBranchbox
missing rewind, eBPF compiler accepting float ports/int CIDRs and
lacking a fragment guard, Postgres evidence accepting the string
"false" for WAL replay, dashboard crashing on malformed snapshots
and failing to bind IPv6 loopback, CLI state duplicate JSON keys.
"""
import asyncio
import base64
import csv
import hashlib
import http.client
import io
import json
import pathlib
import sys
import tarfile
import tempfile
import threading
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
import branchbox
from branchbox import AsyncBranchbox, Branchbox, normalize_egress
from branchbox.cli import _load_state, _save_state
from branchbox.doctor import run_doctor
from branchbox.server import dashboard_html, make_server, prometheus
from branchbox.systems import (PostgresBranchPlan, compile_ebpf_egress,
                               evaluate_legs, verify_ebpf_source)
from virtax import aconnect, connect
from virtax.testing import AsyncFakeTransport, InMemoryControl
import verify_dist


def fake_box():
    return Branchbox(connect(transport=InMemoryControl()))


class EgressMisuseTest(unittest.TestCase):
    def test_allow_next_to_open_or_off_refused(self):
        for preset in ("open", "off", True, False,
                       [{"action": "deny", "to": "0.0.0.0/0",
                         "ports": [1]}]):
            with self.assertRaises(ValueError, msg=repr(preset)):
                normalize_egress(preset, allow=["203.0.113.0/24"])

    def test_split_deny_and_tcp_udp_pair_close_egress(self):
        label, _ = normalize_egress([
            {"action": "allow", "to": "10.0.0.0/24", "ports": [443]},
            {"action": "deny", "to": "0.0.0.0/0",
             "ports": [(1, 32768), (32769, 65535)]},
            {"action": "deny", "to": "::/0", "protocol": "tcp"},
            {"action": "deny", "to": "::/0", "protocol": "udp"}])
        self.assertEqual(label, "custom")
        # A gap in the deny union is still fail-open: refused.
        with self.assertRaises(ValueError):
            normalize_egress([
                {"action": "allow", "to": "10.0.0.0/24", "ports": [443]},
                {"action": "deny", "to": "0.0.0.0/0",
                 "ports": [(1, 32768), (32770, 65535)]},
                {"action": "deny", "to": "::/0", "ports": [(1, 65535)]}])
        # tcp-only deny leaves udp open: refused.
        with self.assertRaises(ValueError):
            normalize_egress([
                {"action": "allow", "to": "10.0.0.0/24", "ports": [443]},
                {"action": "deny", "to": "0.0.0.0/0", "protocol": "tcp"},
                {"action": "deny", "to": "::/0", "protocol": "tcp"}])

    def test_fork_mixed_egresses_allow_feeds_allowlist_only(self):
        box = fake_box()
        sandbox = box.sandbox("docker.io/library/python:3.12-slim")
        point = box.checkpoint(sandbox)
        branches = box.fork(point, 2, egresses=["off", "allowlist"],
                            allow=["203.0.113.0/24"])
        self.assertEqual([b.egress for b in branches],
                         ["off", "allowlist"])
        with self.assertRaises(ValueError):
            box.fork(point, 1, egress="open",
                     allow=["203.0.113.0/24"])


class AsyncParityTest(unittest.TestCase):
    def test_sync_async_public_method_sets_match(self):
        sync = {m for m in dir(Branchbox) if not m.startswith("_")}
        async_ = {m for m in dir(AsyncBranchbox)
                  if not m.startswith("_")}
        self.assertEqual(sync, async_)

    def test_async_rewind_round_trip(self):
        async def go():
            box = AsyncBranchbox(aconnect(
                transport=AsyncFakeTransport(InMemoryControl())))
            sandbox = await box.sandbox(
                "docker.io/library/python:3.12-slim")
            point = await box.checkpoint(sandbox)
            branch = (await box.fork(point, 1))[0]
            fresh = await box.rewind(branch, point)
            self.assertEqual(fresh.name, branch.name)
            self.assertEqual(fresh.timeline[-1]["label"], "rewind")
            with self.assertRaises(ValueError):
                await box.rewind(fresh)  # no Point object passed
        asyncio.run(go())

    def test_version_exported(self):
        self.assertIn("__version__", branchbox.__all__)


class SystemsStrictTest(unittest.TestCase):
    def test_ebpf_compiler_refuses_costumes(self):
        for bad in ([("10.0.0.0/24", 443.0)], [("10.0.0.0/24", True)],
                    [(12345, 443)], ["10.0.0.0/24"],
                    [("10.0.0.0/24",)], "10.0.0.0/24", None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                compile_ebpf_egress(bad)

    def test_ebpf_fragment_guard_present_and_verified(self):
        src = compile_ebpf_egress([("203.0.113.0/24", 443)])
        self.assertIn("frag_off & htons(0x1fff)", src)
        verdict = verify_ebpf_source(src)
        self.assertTrue(verdict["passed"], verdict["checks"])
        self.assertTrue(verdict["checks"]["fragment_guard"])

    def test_postgres_evidence_exactly_true(self):
        plan = PostgresBranchPlan("prod", "feature_x", "pnt_1")
        forged = plan.evidence(
            pg_isready_out="x - accepting connections",
            wal_replayed="false", lsn="0/1", select_one=True)
        self.assertFalse(forged["passed"])
        self.assertFalse(forged["connection_published"])
        self.assertFalse(plan.readiness("accepting connections",
                                        "yes")["ready"])
        self.assertFalse(PostgresBranchPlan.valid_lsn(123))
        self.assertFalse(PostgresBranchPlan.valid_lsn(None))

    def test_postgres_validate_never_raises_on_types(self):
        for plan in (PostgresBranchPlan(1, "b", "pnt_1"),
                     PostgresBranchPlan("a", "b", 7),
                     PostgresBranchPlan("a", "b", "pnt_1",
                                        scale_to_zero_idle_s="300"),
                     PostgresBranchPlan("a", "b", "pnt_1",
                                        scale_to_zero_idle_s=True)):
            self.assertTrue(plan.validate(), plan)

    def test_postgres_connection_string_strict(self):
        plan = PostgresBranchPlan("prod", "feature_x", "pnt_1")
        self.assertEqual(
            plan.connection_string("::1"),
            "postgresql://postgres@[::1]:5432/feature_x"
            "?sslmode=require")
        for host, port in (("db.example.com", 5432.0),
                           ("db.example.com", True),
                           ("evil.com@attacker.example", 5432),
                           ("-bad.example.com", 5432),
                           ("bad_host.example.com", 5432)):
            with self.assertRaises(ValueError, msg=f"{host}:{port}"):
                plan.connection_string(host, port)

    def test_evaluate_legs_non_dict_fails_closed(self):
        verdict = evaluate_legs(None, ("a", "b"))
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["failed_legs"], ["a", "b"])


class DashboardRobustTest(unittest.TestCase):
    def test_malformed_snapshots_render(self):
        for snap in ({"by_egress": {}},
                     {"branches": {"x": "bad"}},
                     {"branches": {"x": {"timeline": "bad",
                                         "attestation": "bad"}}},
                     None, "bad", 42):
            self.assertIn("branchbox_branches", prometheus(snap))
            self.assertIn("<html", dashboard_html(snap))

    def test_negative_counters_clamped_ttl_kept(self):
        metrics = prometheus({"branches": {
            "x": {"execs": -3, "ttl_left": -5}}})
        self.assertIn("branchbox_branch_execs", metrics)
        self.assertNotIn(" -3", metrics)
        self.assertIn("ttl_left_seconds", metrics)
        self.assertIn(" -5", metrics)

    def test_label_control_chars_stripped(self):
        metrics = prometheus({"branches": {"a\tb\x01c": {}}})
        self.assertNotIn("\x01", metrics)
        self.assertNotIn("\t", metrics)

    def test_ipv6_loopback_bind(self):
        box = fake_box()
        try:
            server = make_server(box, host="::1", port=0)
        except OSError as exc:  # no IPv6 in this environment
            self.skipTest(f"IPv6 unavailable: {exc}")
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection(
                "::1", server.server_address[1], timeout=5)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            resp.read()
            conn.close()
        finally:
            server.shutdown()
            server.server_close()


class CliStateTest(unittest.TestCase):
    def test_duplicate_json_keys_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "state.json"
            path.write_text(
                '{"version": 1, "fake": true, "fake": false,'
                ' "branches": {}, "fake_control": {}}')
            with self.assertRaises(SystemExit):
                _load_state(str(path), fake=True)

    def test_save_state_owner_only_and_loadable(self):
        box = fake_box()
        with tempfile.TemporaryDirectory() as tmp:
            path = str(pathlib.Path(tmp) / "state.json")
            _save_state(path, box, fake=True,
                        control=InMemoryControl())
            mode = pathlib.Path(path).stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)
            state = _load_state(path, fake=True)
            self.assertEqual(state["version"], 1)


def _wheel_bytes(extra=None, tamper=False):
    files = {
        "virtax/descriptor.bin": b"descriptor",
        "virtax/py.typed": b"",
        "branchbox/py.typed": b"",
        "branchbox-0.2.0.dist-info/METADATA":
            b"Metadata-Version: 2.1\nName: branchbox\nVersion: 0.2.0\n",
        "branchbox-0.2.0.dist-info/licenses/LICENSE": b"Apache",
    }
    if extra:
        files.update(extra)
    rows = []
    for name, data in files.items():
        digest = base64.urlsafe_b64encode(
            hashlib.sha256(data).digest()).rstrip(b"=").decode()
        if tamper and name.endswith("descriptor.bin"):
            digest = "A" * len(digest)
        rows.append([name, f"sha256={digest}", str(len(data))])
    rows.append(["branchbox-0.2.0.dist-info/RECORD", "", ""])
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows(rows)
    files["branchbox-0.2.0.dist-info/RECORD"] = out.getvalue().encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as wheel:
        for name, data in files.items():
            wheel.writestr(name, data)
    return buf.getvalue()


class VerifyDistTest(unittest.TestCase):
    def _write(self, tmp, name, data):
        path = pathlib.Path(tmp) / name
        path.write_bytes(data)
        return path

    def test_good_wheel_passes_tampered_and_banned_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = self._write(tmp, "branchbox-0.2.0-py3-none-any.whl",
                               _wheel_bytes())
            self.assertEqual(verify_dist.check_wheel(good, "0.2.0"), [])
            bad = self._write(tmp, "tampered.whl",
                              _wheel_bytes(tamper=True))
            self.assertTrue(any("hash mismatch" in e for e in
                                verify_dist.check_wheel(bad, "0.2.0")))
            banned = self._write(
                tmp, "banned.whl",
                _wheel_bytes(extra={".env": b"SECRET=1"}))
            self.assertTrue(any("banned" in e for e in
                                verify_dist.check_wheel(banned, "0.2.0")))

    def test_sdist_contract_and_escape_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "branchbox-0.2.0.tar.gz"
            names = [f"branchbox-0.2.0/{suffix}" for suffix in
                     verify_dist.SDIST_REQUIRED_SUFFIXES]
            names.append(
                "branchbox-0.2.0/tests/test_category_audit_upgrades.py")
            with tarfile.open(path, "w:gz") as tar:
                for name in names:
                    data = b"x"
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            self.assertEqual(verify_dist.check_sdist(path, "0.2.0"), [])
            evil = pathlib.Path(tmp) / "evil.tar.gz"
            with tarfile.open(evil, "w:gz") as tar:
                info = tarfile.TarInfo("../escape.txt")
                info.size = 1
                tar.addfile(info, io.BytesIO(b"x"))
            self.assertTrue(any("escaping" in e for e in
                                verify_dist.check_sdist(evil, "0.2.0")))


class ClaimsAndSupplyChainTest(unittest.TestCase):
    def test_stale_claims_gone(self):
        stale = {
            "docs/POSITIONING.md": ["No PyPI release",
                                    "not implemented yet"],
            "ARCHITECTURE.md": ["Not yet on PyPI", "129 passing",
                                "Publish to PyPI (name"],
            "CONTRIBUTING.md": ["CI runs the same suite"],
        }
        for doc, phrases in stale.items():
            text = (ROOT / doc).read_text()
            for phrase in phrases:
                self.assertNotIn(phrase, text, f"{doc}: {phrase}")

    def test_pending_live_proofs_still_labelled(self):
        for doc in ("README.md", "docs/DOSSIER.md",
                    "docs/POSITIONING.md"):
            text = (ROOT / doc).read_text()
            self.assertIn("pending", text, doc)

    def test_supply_chain_files(self):
        manifest = (ROOT / "MANIFEST.in").read_text()
        for need in ("SECURITY.md", "CONTRIBUTING.md", "LICENSE",
                     "scripts", "Dockerfile.guest-host-proof"):
            self.assertIn(need, manifest)
        gitignore = (ROOT / ".gitignore").read_text()
        for need in ("cluster.toml", ".branchbox-host-diag.json",
                     ".env.*"):
            self.assertIn(need, gitignore)
        self.assertIn("@stellarlumens29",
                      (ROOT / ".github" / "CODEOWNERS").read_text())
        dependabot = (ROOT / ".github" / "dependabot.yml").read_text()
        self.assertEqual(dependabot.count("cooldown:"), 2)
        self.assertIn("license-files",
                      (ROOT / "pyproject.toml").read_text())

    def test_doctor_new_checks_pass(self):
        verdict = run_doctor()
        self.assertTrue(verdict["passed"], verdict)
        names = {c["name"] for c in verdict["checks"]}
        self.assertIn("systems_evidence", names)
        self.assertIn("dashboard_malformed_snapshot", names)


if __name__ == "__main__":
    unittest.main()
