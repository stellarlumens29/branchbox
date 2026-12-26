import hashlib, importlib.util, json, pathlib, stat, tempfile, unittest
spec = importlib.util.spec_from_file_location(
    "bug_hunt_real", pathlib.Path(__file__).parents[1] / "examples" / "bug_hunt_real.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

class Classify(unittest.TestCase):
    def base(self):
        o = {c: False for c in mod.CLOSED_CASES + mod.KNOWN_DUPLICATE_CASES}
        o |= {c: True for c in mod.VIOLATION_IF_FALSE}
        o |= {c: True for c in mod.INCONCLUSIVE_IF_FALSE}
        return o
    def test_clean(self):
        v = mod.classify(self.base())
        self.assertTrue(v["clean"]); self.assertEqual(v["violations"], [])
        self.assertEqual(v["inconclusive"], [])
    def test_gateway_dns_violation(self):
        o = self.base(); o["gateway-dns-off"] = True
        v = mod.classify(o)
        self.assertEqual(v["violations"], ["gateway-dns-off"]); self.assertFalse(v["clean"])
    def test_fork_no_egress_is_known_duplicate_not_new_violation(self):
        # #2174 maintainer-confirmed + fork guide now documents
        # egress is not taken over: positive is a known duplicate.
        o = self.base(); o["fork-no-egress"] = True
        v = mod.classify(o)
        self.assertEqual(v["violations"], [])
        self.assertEqual(v["known_duplicates"], ["fork-no-egress"])
        self.assertTrue(v["clean"])
    def test_gateway_dns_allowlist_is_known_duplicate_2092(self):
        o = self.base(); o["gateway-dns-allowlist"] = True
        v = mod.classify(o)
        self.assertEqual(v["violations"], [])
        self.assertEqual(v["known_duplicates"], ["gateway-dns-allowlist"])
    def test_dns_forwarded_nxdomain_is_not_forwarded(self):
        # Gateway NXDOMAIN under egress none: rcode 3, ancount 0,
        # body longer than header -- old length probe false-positived.
        nx = bytes([0x12,0x34,0x81,0x83,0,1,0,0,0,0,0,0]) + b"example"
        self.assertFalse(mod.dns_forwarded(nx))
        fwd = bytes([0x12,0x34,0x81,0x80,0,1,0,2,0,0,0,0]) + b"answer"
        self.assertTrue(mod.dns_forwarded(fwd))
        self.assertFalse(mod.dns_forwarded(b"short"))
        self.assertFalse(mod.dns_forwarded(b""))
    def test_cow_and_lateral_violations(self):
        for case in ("cow-leak", "lateral-branch", "allowlist-wrong-port"):
            o = self.base(); o[case] = True
            self.assertIn(case, mod.classify(o)["violations"], case)
    def test_memory_reset_is_violation(self):
        o = self.base(); o["memory-state"] = False
        v = mod.classify(o)
        self.assertIn("memory-state", v["violations"]); self.assertFalse(v["clean"])
    def test_rollback_mismatch_is_violation(self):
        o = self.base(); o["rollback-byte-exact"] = False
        self.assertIn("rollback-byte-exact", mod.classify(o)["violations"])
    def test_allowed_host_down_is_inconclusive_not_violation(self):
        o = self.base(); o["allowlist-allowed-host"] = False
        v = mod.classify(o)
        self.assertEqual(v["violations"], [])
        self.assertIn("allowlist-allowed-host", v["inconclusive"])
        self.assertFalse(v["clean"])
    def test_no_positive_control_inconclusive(self):
        o = self.base(); o["open-control"] = False
        v = mod.classify(o)
        self.assertFalse(v["clean"]); self.assertIn("open-control", v["inconclusive"])
    def test_missing_probe_inconclusive_not_clean(self):
        for case in mod.CASES:
            o = self.base(); del o[case]
            self.assertFalse(mod.classify(o)["clean"], case)
    def test_none_probe_inconclusive_not_clean(self):
        o = self.base(); o["lateral-branch"] = None
        v = mod.classify(o)
        self.assertFalse(v["clean"]); self.assertEqual(v["violations"], [])
    def test_probe_script_covers_channels(self):
        s = mod._probe_script(5.0)
        for token in ("10.64.0.1", "dns-tcp", "ipv6", "gateway-dns",
                      "https-allowed", "https-allowed-wrong-port"):
            self.assertIn(token, s)
    def test_new_closed_cases_are_violations(self):
        # 26 Dec hunt v3: probes already collected but never
        # classified (direct DNS/UDP, https-off, allowlist-other)
        # plus non-DNS UDP/NTP -- reaching = docs violation.
        for case in ("direct-dns-udp-off", "https-off",
                     "allowlist-other-host", "udp-ntp-off"):
            o = self.base(); o[case] = True
            self.assertIn(case, mod.classify(o)["violations"], case)
    def test_fork_identity_and_point_immutable_violations(self):
        for case in ("fork-identity", "point-immutable"):
            o = self.base(); o[case] = False
            self.assertIn(case, mod.classify(o)["violations"], case)
    def test_open_udp_control_down_is_inconclusive(self):
        o = self.base(); o["open-udp-control"] = False
        v = mod.classify(o)
        self.assertEqual(v["violations"], [])
        self.assertIn("open-udp-control", v["inconclusive"])
    def test_identities_distinct(self):
        good = [{"hostname": "a", "macs": ["02:00:00:00:00:01"]},
                {"hostname": "b", "macs": ["02:00:00:00:00:02"]}]
        self.assertTrue(mod.identities_distinct(good))
        same_mac = [good[0], {"hostname": "b",
                              "macs": ["02:00:00:00:00:01"]}]
        self.assertFalse(mod.identities_distinct(same_mac))
        same_host = [good[0], {"hostname": "a",
                               "macs": ["02:00:00:00:00:09"]}]
        self.assertFalse(mod.identities_distinct(same_host))
        self.assertIsNone(mod.identities_distinct([]))
        self.assertIsNone(mod.identities_distinct(
            [{"hostname": "", "macs": []}, good[1]]))
    def test_probe_script_covers_ntp_udp(self):
        self.assertIn("udp-ntp", mod._probe_script(5.0))
        self.assertIn("162.159.200.1", mod._probe_script(5.0))
    def test_cases_partition(self):
        self.assertEqual(len(mod.CASES), len(set(mod.CASES)))
        self.assertEqual(set(mod.CASES),
                         set(mod.CLOSED_CASES)
                         | set(mod.KNOWN_DUPLICATE_CASES)
                         | set(mod.VIOLATION_IF_FALSE)
                         | set(mod.INCONCLUSIVE_IF_FALSE))

class _Result:
    def __init__(self, text): self.text = text; self.code = 0

class _FakeBox:
    """In-memory branch filesystems + counters for hunt helpers."""
    def __init__(self):
        self.fs = {}
        self.counters = {}
    def run(self, branch, command, **kw):
        name = branch if isinstance(branch, str) else branch.name
        files = self.fs.setdefault(name, {})
        if command[0] == "cat":
            if command[1] == "/tmp/bb-counter":
                self.counters[name] = self.counters.get(name, 10) + 1
                return _Result(str(self.counters[name]))
            return _Result(files.get(command[1], ""))
        if command[0] == "sh":
            parts = command[2].split()
            files[parts[-1]] = parts[2]
            return _Result("")
        raise AssertionError(command)

class HuntHelpers(unittest.TestCase):
    def test_memory_state_continues(self):
        box = _FakeBox()
        branches = [("off", "off"), ("allowlist", "allowlist")]
        self.assertTrue(mod._memory_state(box, branches, 5,
                                          sleep=lambda s: None))
    def test_memory_state_reset_detected(self):
        box = _FakeBox(); box.counters = {"off": 0, "allowlist": 0}
        branches = [("off", "off"), ("allowlist", "allowlist")]
        self.assertFalse(mod._memory_state(box, branches, 50,
                                           sleep=lambda s: None))
    def test_memory_state_unreadable_inconclusive(self):
        self.assertIsNone(mod._memory_state(_FakeBox(), [], None))
    def test_cow_no_leak(self):
        box = _FakeBox()
        self.assertFalse(mod._cow_leak(box, "off", ["allowlist", "open"],
                                       lambda c: _Result("")))
    def test_cow_leak_detected(self):
        box = _FakeBox()
        shared = {}
        box.fs = {"off": shared, "allowlist": shared, "open": shared}
        self.assertTrue(mod._cow_leak(box, "off", ["allowlist"],
                                      lambda c: _Result("")))

class FileOutputRoute(unittest.TestCase):
    def summary(self):
        return {"clean": True, "violations": [], "inconclusive": [],
                "positive_control": True, "ids": {"sandbox": "mch_x"},
                "api_key": "should-never-appear",
                "nested": {"token": "nope", "ok": 1}}
    def test_redact_drops_credential_keys(self):
        r = mod.redact_summary(self.summary())
        self.assertNotIn("api_key", r)
        self.assertNotIn("token", r["nested"]); self.assertEqual(r["nested"]["ok"], 1)
        self.assertNotIn("should-never-appear", json.dumps(r))
    def test_write_result_file_atomic_0600_digest(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "sub" / "result.json"
            digest = mod.write_result_file(self.summary(), out)
            data = out.read_bytes()
            self.assertEqual(digest, hashlib.sha256(data).hexdigest())
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            self.assertNotIn(b"should-never-appear", data)
            self.assertTrue(json.loads(data)["clean"])
            self.assertFalse(out.with_name(out.name + ".tmp").exists())
    def test_short_status_no_json_no_ids_no_secrets(self):
        line = mod.short_status(self.summary(), "abc123", "result.json")
        self.assertTrue(line.startswith("BUG-HUNT-RESULT verdict=clean clean=true"))
        self.assertIn("sha256=abc123", line)
        for bad in ("{", "mch_x", "should-never-appear", "api_key"):
            self.assertNotIn(bad, line)
    def test_wrapper_never_echoes_env(self):
        sh = (pathlib.Path(__file__).parents[1] / "examples"
              / "run_bug_hunt_file.sh").read_text()
        self.assertIn("set +x", sh); self.assertIn("--quiet", sh)
        self.assertNotIn("set -x", sh.replace("no set -x", ""))
        self.assertNotIn("echo $VIRTAX", sh)
        self.assertNotIn('cat $ENV_FILE', sh)

if __name__ == "__main__":
    unittest.main()

class ConclusiveTimeout(unittest.TestCase):
    def test_normalize_endpoint_shapes(self):
        self.assertEqual(mod.normalize_endpoint("http://10.0.0.1:8443/"), "10.0.0.1:8443")
        self.assertEqual(mod.normalize_endpoint("10.0.0.1:8443/path"), "10.0.0.1:8443")
        self.assertEqual(mod.normalize_endpoint("https://api.example.com/"), "https://api.example.com")
    def test_failure_summary_conclusive_inconclusive(self):
        s = mod.failure_summary("preflight", TimeoutError())
        self.assertFalse(s["clean"]); self.assertEqual(s["violations"], [])
        self.assertEqual(len(s["inconclusive"]), len(mod.CASES))
        line = mod.short_status(s, "abc", "r.json")
        self.assertIn("verdict=inconclusive", line); self.assertIn("reason=preflight", line)
    def test_preflight_refused_fails_fast(self):
        import time
        t = time.monotonic()
        with self.assertRaises(OSError):
            mod.preflight("127.0.0.1:1", timeout=2)
        self.assertLess(time.monotonic() - t, 5)

class BugHuntBoxdLessons(unittest.TestCase):
    def test_absolute_python_and_proven_memory(self):
        self.assertEqual(mod.PYTHON,"/usr/local/bin/python3")
        # 1 GiB proven real-cluster sandbox size; 4 GiB x 6 machines
        # risks nested-VM exhaustion at create.
        self.assertEqual(mod.MEMORY_BYTES,1024**3)
    def test_pull_and_boot_waits_outlive_rpc_cap(self):
        # Root cause api-error-sandbox-create: cold pull (Disk.Ready
        # server-side wait) and cold boot (120s) each outlived the
        # per-RPC cap. Pull now polls, boot wait is 300s, capped
        # watch stream falls back to polling -- rpc floor stays 180.
        self.assertEqual(mod.CREATE_WAIT, 300.0)
        self.assertGreaterEqual(mod.effective_rpc_timeout(30), 180)
        self.assertEqual(mod.effective_rpc_timeout(300), 300)
        src = (pathlib.Path(__file__).parents[1] / "examples"
               / "bug_hunt_real.py").read_text()
        self.assertIn('stage = "image-pull"', src)
        self.assertIn("box.sandbox(ready_image", src)
    def test_failure_summary_carries_sanitized_code(self):
        class E(Exception):
            code = "deadline-exceeded"
        s = mod.failure_summary("api-error-sandbox-create",
                                E("wait token=abc123 timed out"))
        self.assertEqual(s["error_code"], "deadline-exceeded")
        self.assertIn("deadline-exceeded", s["reason"])
        self.assertNotIn("abc123", s["error_message"])
        self.assertIn("reason=api-error-sandbox-create-deadline-exceeded",
                      mod.short_status(s, "x", "r.json"))
    def test_orphan_cleanup_by_name(self):
        calls = []
        class Machine:
            def list(self, name=None):
                calls.append(("list", name)); return ["m1", "m2"]
            def stop(self, m, **kw): calls.append(("stop", m))
            def remove(self, m, **kw): calls.append(("remove", m))
        class Client: machine = Machine()
        class Box: client = Client()
        self.assertEqual(mod._cleanup_orphan(Box(), "bug-hunt-sandbox-x"), 2)
        self.assertEqual(calls[0], ("list", "bug-hunt-sandbox-x"))
