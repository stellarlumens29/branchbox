"""Live proof packages: Postgres fork + eBPF host loading.

Both runners are fail-closed with a short result line and a
cleanup leg. These tests drive them with a fake Branchbox /
fake subprocess runner + prober; no cluster, root, or network.
A green run here proves the package, not a live fork/load --
docs keep both labelled pending until measured for real.
"""
import contextlib
import importlib.util
import io
import json
import pathlib
import unittest
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "examples" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pg = load("postgres_fork_live")
ebpf = load("ebpf_host_load_proof")


class FakeExec:
    def __init__(self, code=0, text="", errors=b""):
        self.code = code
        self._text = text
        self.errors = errors

    @property
    def text(self):
        return self._text


class FakeMachine:
    def __init__(self, machine_id):
        self.id = machine_id


class FakeBranch:
    def __init__(self):
        self.machine = FakeMachine("mch_branch")
        self.name = "branchbox-pg-branch-0"


class FakePgBox:
    """Stateful fake: seed row on source, branch inherits it,
    branch-only row never appears on source."""

    def __init__(self, *, ready=True, marker=True, cleanup_ok=True):
        self.ready = ready
        self.marker = marker
        self.cleanup_ok = cleanup_ok
        self.rows = {"mch_source": {}, "mch_branch": {}}
        self.discarded = []
        self.removed_points = []
        self.timeouts = {"sandbox": [], "checkpoint": [],
                         "fork": [], "exec": [], "discard": []}
        outer = self

        class MachineApi:
            def exec(self, machine, command, timeout=None):
                outer.timeouts["exec"].append(timeout)
                return outer._exec(machine.id, command[-1])

        class PointApi:
            def remove(self, point, timeout=None):
                outer.timeouts["discard"].append(timeout)
                if not outer.cleanup_ok:
                    raise RuntimeError("point remove failed")
                outer.removed_points.append(point.id)

        class Client:
            machine = MachineApi()
            point = PointApi()

            def close(self):
                pass

        self.client = Client()

    def sandbox(self, image, **kw):
        assert kw["egress"] == "off"
        self.sandbox_kw = kw
        self.timeouts["sandbox"].append(kw.get("create_timeout"))
        return FakeMachine("mch_source")

    def checkpoint(self, machine, name=None, timeout=None):
        self.timeouts["checkpoint"].append(timeout)
        self.rows["mch_branch"] = dict(self.rows["mch_source"])
        return FakeMachine("pnt_pg")

    def fork(self, point, count, **kw):
        assert kw["egress"] == "off"
        self.timeouts["fork"].append(kw.get("create_timeout"))
        return [FakeBranch()]

    def discard(self, branch, force=False, timeout=None):
        self.timeouts["discard"].append(timeout)
        self.discarded.append(branch.name)

    def discard_sandbox(self, machine, timeout=None):
        self.timeouts["discard"].append(timeout)
        self.discarded.append(machine.id)

    def _exec(self, machine_id, script):
        rows = self.rows[machine_id]
        if "pg_isready" in script:
            if not self.ready:
                return FakeExec(1, "no response")
            return FakeExec(
                0, "/tmp:5432 - accepting connections\n1")
        if "CREATE TABLE" in script:
            rows[1] = "pre-fork"
            return FakeExec(0, "pre-fork")
        if "INSERT INTO branchbox_proof VALUES (2" in script:
            rows[2] = "branch-only"
            return FakeExec(0, "1")
        if "WHERE id=1" in script:
            note = rows.get(1) if self.marker else None
            return FakeExec(0, note or "")
        if "WHERE id=2" in script:
            return FakeExec(0, "1" if 2 in rows else "0")
        if "pg_current_wal_lsn" in script:
            return FakeExec(0, "0/16B3748|false")  # boolean||text renders false, not f
        return FakeExec(0, "")


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


def run_pg(box, env=None):
    code, lines, _clock = run_pg_clock(box, env)
    return code, lines


def run_pg_clock(box, env=None):
    clock = FakeClock()
    box.clock = clock
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = pg.run_proof(box, env=env or {},
                            now=clock.now, sleep=clock.sleep)
    lines = [line for line in out.getvalue().splitlines() if line]
    return code, lines, clock


class PostgresForkProofTests(unittest.TestCase):
    def test_happy_path_all_legs_and_cleanup(self):
        box = FakePgBox()
        code, lines = run_pg(box)
        self.assertEqual(code, 0, lines)
        self.assertTrue(lines[0].startswith(
            "POSTGRES-FORK-RESULT passed=true failed=none"))
        self.assertIn("lsn=0/16B3748", lines[0])
        self.assertNotIn("mch_", lines[0])
        result = json.loads(lines[1].split(" ", 1)[1])
        self.assertTrue(result["fork_evidence"]["passed"])
        self.assertTrue(
            result["fork_evidence"]["connection_published"])
        self.assertEqual(box.discarded,
                         ["branchbox-pg-branch-0", "mch_source"])
        self.assertEqual(box.removed_points, ["pnt_pg"])

    def test_marker_missing_fails_closed(self):
        code, lines = run_pg(FakePgBox(marker=False))
        self.assertEqual(code, 1)
        self.assertIn("passed=false", lines[0])
        self.assertIn("marker_present", lines[0])
        result = json.loads(lines[1].split(" ", 1)[1])
        self.assertFalse(
            result["fork_evidence"]["connection_published"])
        self.assertTrue(result["cleanup"])

    def test_source_never_ready_reason_classified(self):
        code, lines = run_pg(
            FakePgBox(ready=False),
            env={"BRANCHBOX_PG_READY_TIMEOUT": "3",
                 "BRANCHBOX_PG_TIMEOUT": "10"})
        self.assertEqual(code, 1)
        self.assertIn("source_ready", lines[0])
        self.assertIn("reason=source-ready:", lines[0])
        self.assertIn("cleanup=true", lines[0])

    def test_cleanup_failure_fails_run(self):
        code, lines = run_pg(FakePgBox(cleanup_ok=False))
        self.assertEqual(code, 1)
        self.assertIn("cleanup", lines[0])
        self.assertIn("cleanup=false", lines[0])

    def test_bad_config_exit_two_nothing_created(self):
        code, lines = run_pg(
            FakePgBox(), env={"BRANCHBOX_PG_IMAGE": "bad;rm"})
        self.assertEqual(code, 2)
        self.assertIn("reason=config:", lines[0])

    def test_quiet_only_short_line_no_secrets(self):
        code, lines = run_pg(
            FakePgBox(), env={"BRANCHBOX_PG_QUIET": "1"})
        self.assertEqual(code, 0)
        self.assertEqual(len(lines), 1)
        self.assertNotIn("{", lines[0])


class FakeDone:
    def __init__(self, code=0, stdout="", stderr=""):
        self.returncode = code
        self.stdout = stdout
        self.stderr = stderr


class FakeRunner:
    """tc/clang fake: filter visible only while attached."""

    def __init__(self, *, attach_ok=True):
        self.attach_ok = attach_ok
        self.attached = False
        self.calls = []

    def __call__(self, argv, capture_output=True, text=True,
                 timeout=60):
        self.calls.append(argv)
        if "clang" in argv[0]:
            obj = argv[argv.index("-o") + 1]
            pathlib.Path(obj).write_bytes(b"\x7fELF-fake")
            return FakeDone(0)
        if argv[:3] == ["tc", "qdisc", "show"]:
            return FakeDone(0, "qdisc clsact ffff:")
        if argv[:3] == ["tc", "qdisc", "add"]:
            return FakeDone(0)
        if argv[:3] == ["tc", "filter", "add"]:
            if not self.attach_ok:
                return FakeDone(
                    1, "", "Operation not permitted token=abc123")
            self.attached = True
            return FakeDone(0)
        if argv[:3] == ["tc", "filter", "del"]:
            self.attached = False
            return FakeDone(0)
        if argv[:3] == ["tc", "filter", "show"]:
            return FakeDone(
                0, "filter bpf branchbox_egress"
                if self.attached else "")
        return FakeDone(0)


class FakeProber:
    """Connects until attach, then only the allowed probe."""

    def __init__(self, runner, allowed=("93.184.216.34", 443)):
        self.runner = runner
        self.allowed = allowed

    def __call__(self, address, timeout=5.0):
        if self.runner.attached and address != self.allowed:
            raise TimeoutError("dropped")
        return True


def run_ebpf(runner=None, prober=None, **kw):
    runner = runner or FakeRunner()
    prober = prober or FakeProber(runner)
    out = io.StringIO()
    args = {"interface": "eth0",
            "allow": ["93.184.216.0/24:443"],
            "probe_allow": "93.184.216.34:443",
            "probe_deny": "1.1.1.1:53",
            "confirm_attach": True,
            "runner": runner, "prober": prober,
            "which": lambda name: f"/usr/bin/{name}",
            "geteuid": lambda: 0, "env": {}}
    args.update(kw)
    with contextlib.redirect_stdout(out):
        code = ebpf.run_proof(**args)
    lines = [line for line in out.getvalue().splitlines() if line]
    return code, lines, runner


class EbpfLoadProofTests(unittest.TestCase):
    def test_dry_run_labelled_never_attaches(self):
        runner = FakeRunner()
        code, lines, _ = run_ebpf(runner=runner, dry_run=True,
                                  confirm_attach=False)
        self.assertEqual(code, 0, lines)
        self.assertIn("dry_run=true", lines[0])
        self.assertEqual(runner.calls, [])
        result = json.loads(lines[1].split(" ", 1)[1])
        self.assertIn("not claimed", result["honesty"])
        self.assertFalse(result["attached"])

    def test_live_happy_path_detaches_and_binds_sha(self):
        code, lines, runner = run_ebpf()
        self.assertEqual(code, 0, lines)
        self.assertTrue(lines[0].startswith(
            "EBPF-LOAD-RESULT passed=true dry_run=false"))
        self.assertFalse(runner.attached)
        result = json.loads(lines[1].split(" ", 1)[1])
        self.assertTrue(result["load_evidence"]["passed"])
        self.assertTrue(result["positive_control"])
        self.assertTrue(result["detached"] and result["cleanup"])

    def test_no_confirm_refuses_before_touching_interface(self):
        runner = FakeRunner()
        code, lines, _ = run_ebpf(runner=runner,
                                  confirm_attach=False)
        self.assertEqual(code, 2)
        self.assertIn("reason=config:confirm-attach-required",
                      lines[0])
        self.assertEqual(runner.calls, [])

    def test_attach_permission_failure_classified_no_secret(self):
        code, lines, runner = run_ebpf(
            runner=FakeRunner(attach_ok=False))
        self.assertEqual(code, 1)
        self.assertIn("reason=attach:permission-denied", lines[0])
        self.assertNotIn("abc123", "\n".join(lines))
        self.assertFalse(runner.attached)

    def test_positive_control_failure_cannot_fake_deny(self):
        def dead(address, timeout=5.0):
            raise TimeoutError("unreachable")
        code, lines, runner = run_ebpf(prober=dead)
        self.assertEqual(code, 1)
        self.assertIn("reason=positive-control:", lines[0])
        self.assertFalse(runner.attached)

    def test_bad_allow_and_interface_exit_two(self):
        code, lines, _ = run_ebpf(allow=["0.0.0.0/0:443"])
        self.assertEqual(code, 2)
        code, lines, _ = run_ebpf(interface="eth0;id")
        self.assertEqual(code, 2)

    def test_parse_allow_probe_pure(self):
        self.assertEqual(
            ebpf.parse_allow(["1.1.1.1/32:53:udp"]),
            [("1.1.1.1/32", 53, "udp")])
        with self.assertRaises(ValueError):
            ebpf.parse_probe("example.com:443", "--probe-allow")


class EvidenceLegTests(unittest.TestCase):
    def test_truthy_is_not_a_pass(self):
        from branchbox.systems import (evaluate_legs,
                                       postgres_fork_evidence)
        result = {leg: True for leg in pg.LEGS}
        result["cleanup"] = "yes"
        verdict = postgres_fork_evidence(result)
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["failed_legs"], ["cleanup"])
        self.assertFalse(verdict["connection_published"])
        self.assertFalse(evaluate_legs({}, pg.LEGS)["passed"])


if __name__ == "__main__":
    unittest.main()


class LiveFailureRegressionTests(unittest.TestCase):
    """27 Dec live run: image stage=build, pg source_ready,
    ebpf positive-control unreachable. Pin the fixes."""

    def test_postgres_official_entrypoint_trust_env(self):
        # No command override / custom boot shell: entrypoint
        # drops root and initdb; trust via sandbox env support.
        self.assertEqual(pg.PG_ENV["POSTGRES_HOST_AUTH_METHOD"], "trust")
        self.assertIn("listen_addresses=", pg.PG_ARGS)
        box = FakePgBox()
        code, lines = run_pg(box)
        self.assertEqual(code, 0, lines)
        self.assertEqual(box.sandbox_kw["env"], pg.PG_ENV)
        self.assertEqual(box.sandbox_kw["args"], pg.PG_ARGS)
        self.assertNotIn("command", box.sandbox_kw)
        self.assertEqual(
            pg.classify("source-ready",
                        RuntimeError("cannot be run as root")),
            "source-ready:root-initdb")

    def test_ebpf_veth_positive_control_self_contained(self):
        runner = FakeRunner()
        calls = runner.calls
        orig = runner.__call__

        def with_ip(argv, capture_output=True, text=True,
                    timeout=60):
            if argv[0] == "ip":
                calls.append(argv)
                return FakeDone(0)
            return orig(argv, capture_output=capture_output,
                        text=text, timeout=timeout)
        prober = FakeProber(
            runner, allowed=(ebpf.VETH_PEER_IP,
                             ebpf.VETH_ALLOW_PORT))

        class FakeProc:
            def terminate(self):
                pass

            def wait(self, timeout=None):
                return 0

            def kill(self):
                pass
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ebpf.run_proof(
                interface=ebpf.VETH_HOST, allow=None,
                confirm_attach=True, setup_veth=True,
                runner=with_ip, prober=prober,
                which=lambda name: f"/usr/bin/{name}",
                geteuid=lambda: 0, env={},
                popen=lambda *a, **kw: FakeProc())
        lines = [l for l in out.getvalue().splitlines() if l]
        self.assertEqual(code, 0, lines)
        self.assertIn("passed=true", lines[0])
        joined = [" ".join(c) for c in calls]
        self.assertTrue(any("netns add" in j for j in joined))
        self.assertTrue(any("netns del" in j for j in joined))
        result = json.loads(lines[1].split(" ", 1)[1])
        self.assertTrue(result["positive_control"])
        self.assertTrue(result["cleanup"])


class ManifestEbpfDiagRegressionTests(unittest.TestCase):
    def test_ebpf_bad_cli_still_short_line(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                ebpf.main(["--no-setup-veth"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("EBPF-LOAD-RESULT passed=false",
                      out.getvalue())

    def test_ebpf_bare_invocation_defaults_to_veth(self):
        seen = {}
        original = ebpf.run_proof
        ebpf.run_proof = lambda **kw: seen.update(kw) or 0
        try:
            self.assertEqual(ebpf.main([]), 0)
            self.assertTrue(seen["setup_veth"])
            self.assertEqual(seen["interface"], ebpf.VETH_HOST)
            seen.clear()
            self.assertEqual(
                ebpf.main(["--interface", "eth0",
                           "--allow", "10.0.0.0/24:443"]), 0)
            self.assertFalse(seen["setup_veth"])
        finally:
            ebpf.run_proof = original

    def test_postgres_deadline_timeout_short_line(self):
        # Overall deadline already spent: the leg must print
        # its short line naming the timeout, not die silent
        # for the runner to kill.
        out = io.StringIO()
        ticks = iter([0.0] + [1000.0] * 50)
        with contextlib.redirect_stdout(out):
            code = pg.run_proof(
                box=object(),
                env={"BRANCHBOX_PG_QUIET": "1",
                     "BRANCHBOX_PG_TIMEOUT": "10"},
                now=lambda: next(ticks),
                sleep=lambda s: None)
        self.assertEqual(code, 1)
        line = out.getvalue().strip()
        self.assertTrue(line.startswith(
            "POSTGRES-FORK-RESULT passed=false"))
        self.assertIn("timed-out", line)

    def test_ebpf_detach_runner_raises_still_short_line(self):
        runner = FakeRunner()
        orig = runner.__call__
        def boom(argv, capture_output=True, text=True, timeout=60):
            if argv[:3] == ["tc", "filter", "del"]:
                raise FileNotFoundError("tc missing")
            return orig(argv, capture_output=capture_output,
                        text=text, timeout=timeout)
        code, lines, _ = run_ebpf(runner=boom)
        self.assertEqual(code, 1)
        self.assertTrue(lines[0].startswith("EBPF-LOAD-RESULT"))
        self.assertIn("cleanup", lines[0])


class ToolchainAndShortLineTests(unittest.TestCase):
    def test_versioned_clang_counts(self):
        code, lines, _ = run_ebpf(
            which=lambda name: None
            if name.startswith("clang") or name == "apt-get"
            else f"/usr/bin/{name}")
        # clang-18 absent too in that map: install path needs
        # apt-get, also absent -> classified, short line kept.
        self.assertEqual(code, 1)
        self.assertIn("tools-missing", lines[0])
        code, lines, _ = run_ebpf(
            which=lambda name: "/usr/bin/clang-18"
            if name == "clang-18" else
            (None if name == "clang" else f"/usr/bin/{name}"))
        self.assertEqual(code, 0, lines)

    def test_missing_clang_installed_then_compiles(self):
        state = {"installed": False}

        def which(name):
            if name.startswith("clang"):
                return "/usr/bin/clang" if state["installed"] \
                    else None
            return f"/usr/bin/{name}"

        def installer(missing, runner, geteuid=None):
            self.assertEqual(missing, ["clang"])
            state["installed"] = True

        code, lines, _ = run_ebpf(which=which,
                                  installer=installer)
        self.assertEqual(code, 0, lines)
        result = json.loads(lines[1].split(" ", 1)[1])
        self.assertEqual(result["tools_installed"], ["clang"])

    def test_install_opt_out_classified(self):
        code, lines, _ = run_ebpf(
            which=lambda name: None if name.startswith("clang")
            else f"/usr/bin/{name}",
            env={"BRANCHBOX_EBPF_INSTALL_TOOLS": "0"})
        self.assertEqual(code, 1)
        self.assertIn("reason=preflight:tools-missing", lines[0])

    def test_postgres_source_stopped_retries_fresh(self):
        box = FakePgBox(ready=False)
        boots = {"n": 0}
        real_sandbox = box.sandbox

        def sandbox(image, **kw):
            boots["n"] += 1
            assert kw["memory"] == 4 * 1024 ** 3
            box.ready = boots["n"] > 1
            return real_sandbox(image, **kw)

        box.sandbox = sandbox

        class Phase:
            phase = "stopped"
            ended = {"code": 1}

        def get(machine):
            # First source stopped at boot; retry runs.
            if boots["n"] == 1:
                return Phase()
            raise RuntimeError("no phase probe needed")

        box.client.machine.get = get
        code, lines = run_pg(box)
        self.assertEqual(code, 0, lines)
        self.assertEqual(boots["n"], 2)
        result = json.loads(lines[1].split(" ", 1)[1])
        self.assertEqual(result["source_boot_attempts"], 2)

    def test_postgres_source_stopped_twice_classified(self):
        box = FakePgBox(ready=False)

        class Phase:
            phase = "stopped"
            ended = {"code": 137}

        box.client.machine.get = lambda machine: Phase()
        box.client.machine.logs = lambda machine, tail=50: [
            SimpleNamespace(
                text="FATAL: data directory has wrong "
                     "ownership permission denied")]
        code, lines = run_pg(
            box, env={"BRANCHBOX_PG_READY_TIMEOUT": "30",
                      "BRANCHBOX_PG_TIMEOUT": "60"})
        self.assertEqual(code, 1)
        self.assertIn("reason=source-ready:machine-stopped",
                      lines[0])
        self.assertIn("cleanup=true", lines[0])
        # Boot log reason codes captured, raw text never.
        result = json.loads(lines[1].split(" ", 1)[1])
        self.assertIn("boot=boot:permission-denied",
                      json.dumps(result["errors"]))
        self.assertNotIn("wrong ownership",
                         json.dumps(result["errors"]))

    def test_ebpf_compile_missing_header_installs_retries(self):
        calls = {"clang": 0, "install": []}

        class HeaderRunner(FakeRunner):
            def __call__(self, argv, **kw):
                if "clang" in argv[0]:
                    calls["clang"] += 1
                    calls.setdefault("argv", []).append(argv)
                    if calls["clang"] == 1:
                        return FakeDone(
                            1, "", "fatal error: "
                            "'asm/types.h' file not found")
                return super().__call__(argv, **kw)

        def installer(missing, runner, geteuid=None):
            calls["install"].append(list(missing))

        code, lines, _ = run_ebpf(runner=HeaderRunner(),
                                  installer=installer)
        self.assertEqual(code, 0, lines)
        self.assertEqual(calls["install"], [["headers"]])
        self.assertEqual(calls["clang"], 2)
        if pathlib.Path("/usr/include/x86_64-linux-gnu").is_dir():
            for argv in calls["argv"]:
                self.assertIn("-I/usr/include/x86_64-linux-gnu",
                              argv)

    def test_ebpf_missing_header_classified(self):
        self.assertEqual(
            ebpf.classify(
                "compile",
                "clang failed: 'bpf/bpf_helpers.h' "
                "file not found"),
            "compile:missing-header:bpf/bpf_helpers.h")
        # Source itself no longer needs libbpf headers.
        import sys
        sys.path.insert(0, str(ROOT / "src"))
        from branchbox.systems import (compile_ebpf_egress,
                                       verify_ebpf_source)
        src = compile_ebpf_egress([("10.99.0.2/32", 18080)])
        self.assertNotIn("bpf/bpf_helpers.h", src)
        self.assertNotIn("bpf/bpf_endian.h", src)
        self.assertTrue(verify_ebpf_source(src)["passed"])

    def test_postgres_main_crash_still_short_line(self):
        out = io.StringIO()
        original = pg.run_proof
        pg.run_proof = lambda: (_ for _ in ()).throw(
            RuntimeError("boom token=abc123"))
        try:
            with contextlib.redirect_stdout(out):
                code = pg.main()
        finally:
            pg.run_proof = original
        self.assertEqual(code, 1)
        line = out.getvalue().strip()
        self.assertTrue(line.startswith(
            "POSTGRES-FORK-RESULT passed=false"))
        self.assertIn("reason=runner:", line)
        self.assertNotIn("abc123", line)


class CleanupRetryRegressionTests(unittest.TestCase):
    """Live cleanup=false / sweep-failed / detached races:
    async removal must retry, missing counts as gone, transient
    sweep failures a later pass repairs are not failures."""

    def test_sweep_transient_failure_repaired_not_failed(self):
        sweep_mod = load("cleanup_leaked_assets")
        calls = {"remove": 0}

        class NS:
            def __init__(self, items): self._items = items
            def list(self, **kw): return list(self._items)
            def remove(self, _id, **kw):
                calls["remove"] += 1
                if calls["remove"] == 1:
                    raise RuntimeError("in use busy")
                self._items = [i for i in self._items
                               if i.id != _id]
            def stop(self, _id, **kw): pass
            def unpin(self, _id): pass

        class Item:
            def __init__(self, id, name): self.id, self.name = id, name

        class Client:
            machine = NS([Item("m1", "branchbox-pg-source-x")])
            point = NS([]); disk = NS([]); network = NS([])

        counts = sweep_mod.sweep(Client())
        self.assertTrue(counts["passed"])
        self.assertEqual(counts["failed"], 0)
        self.assertEqual(counts["reason"], "none")

    def test_guest_cleanup_retries_network_remove(self):
        gh = load("guest_host_live_slot")
        state = {"net": 0}

        class Machine:
            def stop(self, *a, **k): pass
            def remove(self, *a, **k): pass
            def get(self, *a, **k): raise RuntimeError("not found")

        class Network:
            def remove(self, *a, **k):
                state["net"] += 1
                if state["net"] < 3:
                    raise RuntimeError("in use")

        class Client:
            machine = Machine(); network = Network()

        result = {"errors": {}}
        self.assertTrue(gh._cleanup(
            Client(), "m1", result, network_id="n1",
            sleep=lambda s: None))
        self.assertEqual(state["net"], 3)

    def test_postgres_cleanup_retries_point_remove(self):
        pg = load("postgres_fork_live")
        state = {"point": 0}

        class Point:
            def unpin(self, *a, **k): pass
            def remove(self, *a, **k):
                state["point"] += 1
                if state["point"] < 2:
                    raise RuntimeError("still in use")

        class Box:
            client = type("C", (), {"point": Point()})()
            def discard(self, *a, **k): pass
            def discard_sandbox(self, *a, **k): pass

        result = {"errors": {}}
        self.assertTrue(pg._cleanup(
            Box(), "src", "br", "pnt", result,
            sleep=lambda s: None))

    def test_ebpf_detach_del_error_but_gone_passes(self):
        eb = load("ebpf_host_load_proof")

        def runner(argv, **kw):
            if "del" in argv:
                return SimpleNamespace(
                    returncode=1, stdout="",
                    stderr="RTNETLINK answers: No such file")
            return SimpleNamespace(returncode=0, stdout="",
                                   stderr="")

        result = {"errors": {}}
        gone, clean = eb._detach("bbveth0", True, runner, result,
                                 sleep=lambda s: None)
        self.assertTrue(gone)
        self.assertTrue(clean)


class MachineCreateExactReasonRegressionTests(unittest.TestCase):
    def test_pg_structured_code_and_create_retry(self):
        import sys
        sys.path.insert(0, str(ROOT / "src"))
        from virtax.errors import fail
        err = fail("exhausted", "no-room", "x" * 80,
                   phase="stopped", ended={"code": 1})
        self.assertEqual(
            pg.classify("source-create", err),
            "source-create:exhausted:no-room:phase-stopped:"
            "ended-code-1")
        box = FakePgBox()
        calls = {"n": 0}
        orig = box.sandbox
        def sandbox(image, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise fail("exhausted", "no-room", "no room")
            return orig(image, **kw)
        box.sandbox = sandbox
        code, lines = run_pg(box)
        self.assertEqual(code, 0, lines)
        self.assertEqual(calls["n"], 2)

    def test_ebpf_detach_show_failure_exact_reason(self):
        eb = load("ebpf_host_load_proof")
        def runner(argv, **kw):
            if "del" in argv:
                return SimpleNamespace(returncode=0, stdout="",
                                       stderr="")
            return SimpleNamespace(
                returncode=1, stdout="",
                stderr="Operation not permitted")
        result = {"errors": {}, "detached": False}
        gone, clean = eb._detach("bbveth0", True, runner, result,
                                 sleep=lambda s: None)
        self.assertFalse(gone)
        self.assertFalse(clean)
        self.assertIn("detach:show:permission-denied",
                      result["detach_reason"])
        line = eb.short_result({**result, "passed": False,
                                "failed_legs": ["detached"]})
        self.assertIn("reason=detach:show:permission-denied",
                      line)


class TcFilterTypeAndExactBoolRegressionTests(unittest.TestCase):
    """tc del needs the explicit bpf type matching the add, and
    _filter_present must be an exact bool: pref-only show output
    returned a re.Match, failing the is-True leg and crashing
    the proof JSON."""

    def test_filter_present_exact_bool(self):
        self.assertIs(ebpf._filter_present(
            "filter protocol all pref 49151 bpf chain 0"), True)
        self.assertIs(ebpf._filter_present(
            "filter bpf handle 0xbb01"), True)
        self.assertIs(ebpf._filter_present(
            "filter bpf branchbox_egress"), True)
        self.assertIs(ebpf._filter_present(
            "filter protocol all pref 100 bpf chain 0"), False)
        self.assertIs(ebpf._filter_present(""), False)
        self.assertIs(ebpf._filter_present(None), False)

    def test_pref_only_show_passes_and_del_names_bpf_type(self):
        class PrefOnlyRunner(FakeRunner):
            def __call__(self, argv, **kw):
                if argv[:3] == ["tc", "filter", "show"]:
                    self.calls.append(argv)
                    return FakeDone(
                        0, "filter protocol all pref 49151 "
                        "bpf chain 0 handle 0x1"
                        if self.attached else "")
                return super().__call__(argv, **kw)

        code, lines, runner = run_ebpf(runner=PrefOnlyRunner())
        self.assertEqual(code, 0, lines)
        result = json.loads(lines[1].split(" ", 1)[1])
        self.assertIs(result["filter_visible"], True)
        self.assertIs(result["detached"], True)
        self.assertIs(result["cleanup"], True)
        adds = [c for c in runner.calls
                if c[:3] == ["tc", "filter", "add"]]
        dels = [c for c in runner.calls
                if c[:3] == ["tc", "filter", "del"]]
        self.assertEqual(len(adds), 1)
        self.assertIn("bpf", adds[0])
        self.assertEqual(dels, [[
            "tc", "filter", "del", "dev", "eth0", "egress",
            "pref", ebpf.FILTER_PREF, "handle",
            ebpf.FILTER_HANDLE, "bpf"]])

    def test_guest_config_slug_not_redacted(self):
        # Config ValueErrors slugify to a 40+ char hyphen-joined
        # token; re-sanitizing ate it as an opaque long token and
        # the short line read config:valueerror:-redacted.
        gh = load("guest_host_live_slot")
        try:
            gh.proof_settings({"BRANCHBOX_PROOF_TIMEOUT": "abc"})
            self.fail("config must refuse")
        except ValueError as error:
            reason = gh.startup_reason("config", error)
        self.assertIn("branchbox_proof_timeout", reason)
        self.assertNotIn("redacted", reason)
        line = gh.short_result(
            {"failed_legs": ["config"], "guest_reason": reason,
             "cleanup": True})
        self.assertIn("branchbox_proof_timeout", line)
        self.assertNotIn("redacted", line)
        # Idempotent, but opaque runs / secret keywords still die.
        self.assertEqual(gh.sanitize_token(reason), reason)
        self.assertNotIn("a" * 64,
                         gh.sanitize_token("x:" + "a" * 64))
        self.assertNotIn(
            "supersecretvalue123",
            gh.sanitize_token("token-supersecretvalue123"))


class DeadlinePropagationTests(unittest.TestCase):
    """Overall deadline shared by every stage: reserves for
    checkpoint/fork/branch/evidence/cleanup, timeouts clamped
    to stage boundaries, source-ready cannot consume all."""

    # overall=60: cleanup reserve 6 (work_by=54), evidence
    # 4.8, branch 18, mid 7.2 -> source budget 54-7.2-18-4.8
    # = 24.0 even when ready_timeout asks for 300.
    ENV = {"BRANCHBOX_PG_TIMEOUT": "60",
           "BRANCHBOX_PG_READY_TIMEOUT": "300"}

    def test_timeouts_propagated_and_clamped(self):
        box = FakePgBox()
        code, lines, clock = run_pg_clock(box, env=self.ENV)
        self.assertEqual(code, 0, lines)
        # Sandbox create: 70% of the 24s source share, not the
        # 300s client default.
        self.assertEqual(len(box.timeouts["sandbox"]), 1)
        self.assertAlmostEqual(box.timeouts["sandbox"][0], 16.8)
        # Checkpoint leaves fork reserve (4.8): boundary
        # 54-18-4.8-4.8 = 26.4; fork boundary 54-18-4.8=31.2.
        self.assertAlmostEqual(box.timeouts["checkpoint"][0], 26.4)
        self.assertAlmostEqual(box.timeouts["fork"][0], 31.2)
        # Every exec clamped to the work boundary (54), cap 60.
        self.assertTrue(box.timeouts["exec"])
        self.assertTrue(all(0 < t <= 54
                            for t in box.timeouts["exec"]))
        # Cleanup timeouts clamped to fair slices of the time
        # left to the overall deadline, unused slice rolling
        # forward (work finished at t=0: 60/3, 60/2, 60; had
        # work used all of work_by, slices would start at
        # 6/3=2 from the cleanup reserve).
        self.assertEqual(box.timeouts["discard"],
                         [20.0, 30.0, 60.0])
        result = json.loads(lines[1].split(" ", 1)[1])
        self.assertEqual(result["timeouts"]["cleanup_reserve"], 6.0)
        self.assertEqual(result["timeouts"]["source_budget"], 24.0)

    def test_source_ready_cannot_consume_all(self):
        box = FakePgBox(ready=False)
        code, lines, clock = run_pg_clock(box, env=self.ENV)
        self.assertEqual(code, 1)
        self.assertIn("source_ready", lines[0])
        self.assertIn("cleanup=true", lines[0])
        # Stopped at the 24s source boundary despite
        # ready_timeout=300: mid/branch/evidence/cleanup
        # reserves (36s) untouched, checkpoint/fork never ran.
        self.assertLessEqual(clock.t, 24.0)
        self.assertEqual(box.timeouts["checkpoint"], [])
        self.assertEqual(box.timeouts["fork"], [])
        self.assertEqual(box.discarded, ["mch_source"])
        # Readiness exec timeouts exact-clamped, never rounded
        # up past the boundary.
        self.assertTrue(all(0 < t <= 24.0
                            for t in box.timeouts["exec"]))

    def test_branch_ready_cannot_eat_evidence_or_cleanup(self):
        box = FakePgBox()
        real_fork = box.fork

        def fork(point, count, **kw):
            branches = real_fork(point, count, **kw)
            box.ready = False  # branch never becomes ready
            return branches

        box.fork = fork
        code, lines, clock = run_pg_clock(box, env=self.ENV)
        self.assertEqual(code, 1)
        self.assertIn("branch_ready", lines[0])
        self.assertIn("cleanup=true", lines[0])
        # Branch boundary = work_by 54 - evidence 4.8 = 49.2;
        # cleanup reserve (54..60) still intact and spent on
        # removing branch+source+point.
        self.assertLessEqual(clock.t, 49.2)
        self.assertEqual(box.discarded,
                         ["branchbox-pg-branch-0", "mch_source"])
        self.assertEqual(box.removed_points, ["pnt_pg"])

    def test_slow_checkpoint_starves_fork_not_cleanup(self):
        box = FakePgBox()
        real_checkpoint = box.checkpoint

        def checkpoint(machine, name=None, timeout=None):
            point = real_checkpoint(machine, name=name,
                                    timeout=timeout)
            box.clock.t += 100.0  # capture overran its budget
            return point

        box.checkpoint = checkpoint
        code, lines, clock = run_pg_clock(box, env=self.ENV)
        self.assertEqual(code, 1)
        self.assertIn("reason=fork:timed-out", lines[0])
        self.assertIn("cleanup=true", lines[0])
        # Fork never started on borrowed reserve time; cleanup
        # still attempted every asset exactly once (no retry
        # sleeps past the deadline).
        self.assertEqual(box.timeouts["fork"], [])
        self.assertEqual(box.discarded, ["mch_source"])
        self.assertEqual(box.removed_points, ["pnt_pg"])

    def test_cleanup_reserve_split_across_assets(self):
        clock = FakeClock()
        attempted = []

        class Box:
            class client:
                class point:
                    @staticmethod
                    def unpin(point, timeout=None):
                        attempted.append(("unpin", timeout))

                    @staticmethod
                    def remove(point, timeout=None):
                        attempted.append(("point", timeout))
                        raise RuntimeError("still in use")

            @staticmethod
            def discard(branch, force=False, timeout=None):
                attempted.append(("branch", timeout))
                raise RuntimeError("busy")

            @staticmethod
            def discard_sandbox(machine, timeout=None):
                attempted.append(("source", timeout))
                raise RuntimeError("busy")

        result = {"errors": {}}
        ok = pg._cleanup(Box(), "src", "br", "pnt", result,
                         sleep=clock.sleep, deadline=9.0,
                         now=clock.now)
        self.assertFalse(ok)
        # Each asset got its fair 3s slice: retries/sleeps of
        # the failing branch did not starve source/point, and
        # total cleanup time stayed inside the 9s reserve.
        self.assertLessEqual(clock.t, 9.0)
        labels = [label for label, _ in attempted]
        for label in ("branch", "source", "point"):
            self.assertIn(label, labels)
        self.assertTrue(all(t is None or 0 <= t <= 3.0
                            for _, t in attempted))
        self.assertIn("cleanup", result["errors"])

    def test_no_timeout_client_still_works(self):
        # Current Branchbox checkpoint/discard accept no
        # timeout kwarg: propagation must not TypeError them.
        box = FakePgBox()
        def checkpoint(machine, name=None):
            box.rows["mch_branch"] = dict(box.rows["mch_source"])
            return FakeMachine("pnt_pg")

        box.checkpoint = checkpoint
        box.discard = lambda branch, force=False: \
            box.discarded.append(branch.name)
        box.discard_sandbox = lambda machine: \
            box.discarded.append(machine.id)
        code, lines = run_pg(box, env=self.ENV)
        self.assertEqual(code, 0, lines)
