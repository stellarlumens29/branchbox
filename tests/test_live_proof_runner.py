"""One-command live proof runner: persistent registry/crane,
cluster.toml surgery, short-line capture, honest aggregation.

The failures this pins: crane + registry lived in /tmp and
vanished on reboot, cluster.toml was hand-edited (lost quote),
and guest/host + Postgres + eBPF were three commands with long
JSON in the terminal. No cluster/network/root here: fake
runner/opener/popen throughout.
"""
import importlib.util
import os
import pathlib
import hashlib
import io
import signal
import subprocess
import tarfile
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).parent.parent
spec = importlib.util.spec_from_file_location(
    "live_proof_runner", ROOT / "examples" / "live_proof_runner.py")
runner_mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = runner_mod
spec.loader.exec_module(runner_mod)


def cfg_in(tmp, **kw):
    cfg = runner_mod.Config(
        state=pathlib.Path(tmp) / "state", **kw)
    runner_mod.validate_config(cfg)
    runner_mod.ensure_state(cfg)
    return cfg


class ConfigTests(unittest.TestCase):
    def test_tmp_state_refused(self):
        with self.assertRaises(ValueError):
            runner_mod.validate_config(runner_mod.Config(
                state=pathlib.Path("/tmp/branchbox-state")))

    def test_loopback_registry_refused(self):
        for registry in ("localhost:5000", "127.0.0.1:5000",
                         "0.0.0.0:5000"):
            with self.assertRaises(ValueError, msg=registry):
                runner_mod.validate_config(runner_mod.Config(
                    registry=registry,
                    state=pathlib.Path.home() / "state"))

    def test_latest_tag_refused(self):
        with self.assertRaises(ValueError):
            runner_mod.validate_config(runner_mod.Config(
                tag="latest", state=pathlib.Path.home() / "state"))

    def test_default_image_is_cluster_facing_tag8(self):
        cfg = runner_mod.Config()
        self.assertEqual(cfg.image,
                         "10.0.2.15:5000/branchbox-proof:8")
        self.assertNotIn("/tmp", str(cfg.state))


class PersistentBinaryTests(unittest.TestCase):
    def _fake_crane(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\necho crane-fake-1\n")
        path.chmod(0o755)
        return path

    def test_tmp_crane_migrated_to_persistent_state(self):
        # Adoption only with a pin: the recorded bootstrap hash
        # must match the candidate byte-for-byte.
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            source = self._fake_crane(
                pathlib.Path(tmp) / "download" / "crane")
            runner_mod._record_binary_pin(
                "crane", cfg,
                hashlib.sha256(source.read_bytes()).hexdigest())
            calls = []

            def fake_runner(argv, **kw):
                calls.append(argv)
                return subprocess.CompletedProcess(argv, 0, "ok", "")

            installed = runner_mod.resolve_binary(
                "crane", cfg,
                env={"BRANCHBOX_CRANE_BIN": str(source)},
                which=lambda name: None, runner=fake_runner)
            self.assertEqual(installed, cfg.state / "bin" / "crane")
            self.assertTrue(os.access(installed, os.X_OK))
            self.assertEqual(calls[0][1], "version")
            # Second resolve reuses the hash-verified copy.
            again = runner_mod.resolve_binary(
                "crane", cfg, env={}, which=lambda name: None,
                runner=fake_runner)
            self.assertEqual(again, installed)
            self.assertEqual(len(calls), 1)

    def test_broken_crane_copy_not_kept(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            source = self._fake_crane(pathlib.Path(tmp) / "crane")
            runner_mod._record_binary_pin(
                "crane", cfg,
                hashlib.sha256(source.read_bytes()).hexdigest())
            with self.assertRaises(RuntimeError):
                runner_mod.resolve_binary(
                    "crane", cfg,
                    env={"BRANCHBOX_CRANE_BIN": str(source)},
                    which=lambda name: None,
                    runner=lambda argv, **kw:
                    subprocess.CompletedProcess(argv, 1, "", "bad"))
            self.assertFalse((cfg.state / "bin" / "crane").exists())

    def test_missing_crane_names_persistent_path(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            with self.assertRaises(RuntimeError) as caught:
                runner_mod.resolve_binary(
                    "crane", cfg,
                    env={"BRANCHBOX_CRANE_BOOTSTRAP": "0"},
                    which=lambda name: None)
            self.assertIn(str(cfg.state / "bin" / "crane"),
                          str(caught.exception))
            self.assertIn("not /tmp", str(caught.exception))

    def test_unverified_adopted_crane_never_executed(self):
        # No pin recorded: a crane on PATH/in /tmp is not
        # adopted or run -- bootstrap-only, and with bootstrap
        # disabled it fails closed without probing the binary.
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            source = self._fake_crane(pathlib.Path(tmp) / "crane")
            calls = []
            with self.assertRaises(RuntimeError):
                runner_mod.resolve_binary(
                    "crane", cfg,
                    env={"BRANCHBOX_CRANE_BIN": str(source),
                         "BRANCHBOX_CRANE_BOOTSTRAP": "0"},
                    which=lambda name: None,
                    runner=lambda argv, **kw: calls.append(argv))
            self.assertEqual(calls, [])
            self.assertFalse((cfg.state / "bin" / "crane").exists())

    def test_tampered_persistent_crane_deleted_not_run(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            dest = self._fake_crane(cfg.state / "bin" / "crane")
            runner_mod._record_binary_pin("crane", cfg, "0" * 64)
            calls = []
            with self.assertRaises(RuntimeError):
                runner_mod.resolve_binary(
                    "crane", cfg,
                    env={"BRANCHBOX_CRANE_BOOTSTRAP": "0"},
                    which=lambda name: None,
                    runner=lambda argv, **kw: calls.append(argv))
            self.assertEqual(calls, [])
            self.assertFalse(dest.exists())

    def test_unverified_virtax_install_never_executed(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            source = self._fake_crane(
                pathlib.Path(tmp) / "virtax-install")
            calls = []
            with self.assertRaises(RuntimeError):
                runner_mod.resolve_binary(
                    "virtax-install", cfg,
                    env={"BRANCHBOX_VIRTAX_INSTALL_BIN": str(source),
                         "BRANCHBOX_VIRTAX_INSTALL_BOOTSTRAP": "0"},
                    which=lambda name: None,
                    runner=lambda argv, **kw: calls.append(argv),
                    cwd=pathlib.Path(tmp), home=pathlib.Path(tmp))
            self.assertEqual(calls, [])
            self.assertFalse(
                (cfg.state / "bin" / "virtax-install").exists())


class RegistryTests(unittest.TestCase):
    def test_starts_crane_with_persistent_disk(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            crane = cfg.state / "bin" / "crane"
            crane.parent.mkdir(parents=True, exist_ok=True)
            crane.write_text("#!/bin/sh\n")
            crane.chmod(0o755)
            # Initial probe fails; after start, /v2/ and the
            # catalog probe both answer.
            health = iter([False, True, True])
            started = {}

            class FakeProc:
                pid = 4242

                def poll(self):
                    return None

            def fake_popen(argv, **kw):
                started["argv"] = argv
                started["kw"] = kw
                return FakeProc()

            state = runner_mod.ensure_registry(
                cfg, crane,
                opener=lambda url, timeout: (_ for _ in ()).throw(
                    OSError("down")) if not next(health) else
                _Healthy(),
                popen=fake_popen, sleep=lambda s: None)
            self.assertEqual(state, "started")
            argv = started["argv"]
            self.assertEqual(argv[1:3], ["registry", "serve"])
            self.assertIn("10.0.2.15:5000", argv)
            self.assertNotIn("0.0.0.0:5000", argv)
            disk = argv[argv.index("--disk") + 1]
            self.assertEqual(
                disk, str(cfg.state / "registry-data"))
            self.assertFalse(disk.startswith("/tmp/"))
            self.assertTrue(started["kw"]["start_new_session"])
            self.assertEqual(
                (cfg.state / "registry.pid").read_text(), "4242")

    def test_healthy_registry_reused_not_restarted(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            (cfg.state / "registry.pid").write_text(str(os.getpid()))
            state = runner_mod.ensure_registry(
                cfg, cfg.state / "bin" / "crane",
                opener=lambda url, timeout: _Healthy(),
                popen=lambda *a, **kw: self.fail("restarted"),
                pid_checker=lambda pid, cfg: True)
            self.assertEqual(state, "reused")

    def test_healthy_external_registry_refused(self):
        # The old hand-started in-memory registry answered /v2/
        # like a persistent one until reboot ate the tags.
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            with self.assertRaises(RuntimeError):
                runner_mod.ensure_registry(
                    cfg, cfg.state / "bin" / "crane",
                    opener=lambda url, timeout: _Healthy(),
                    popen=lambda *a, **kw: self.fail("started"))

    def test_catalog_must_answer_not_just_v2(self):
        # A wedged listener can answer /v2/ while pushes hang;
        # health requires the catalog (walks --disk storage).
        def opener(url, timeout):
            if "_catalog" in url:
                raise OSError("wedged")
            return _Healthy()

        self.assertFalse(runner_mod.registry_healthy(
            "10.0.2.15:5000", opener))
        self.assertTrue(runner_mod.registry_healthy(
            "10.0.2.15:5000", lambda url, timeout: _Healthy()))

    def _crane(self, cfg):
        crane = cfg.state / "bin" / "crane"
        crane.parent.mkdir(parents=True, exist_ok=True)
        crane.write_text("#!/bin/sh\n")
        crane.chmod(0o755)
        return crane

    def test_stale_ours_silent_daemon_restarted(self):
        # Live failure: pidfile daemon wedged/silent still owned
        # the port, fresh start died address-in-use every run.
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            (cfg.state / "registry.pid").write_text("1111")
            alive = {1111: True}
            killed = []
            started = {}

            class FakeProc:
                pid = 4242

                def poll(self):
                    return None

            def fake_popen(argv, **kw):
                started["argv"] = argv
                return FakeProc()

            def opener(url, timeout):
                if "argv" not in started:
                    raise OSError("silent")
                return _Healthy()

            state = runner_mod.ensure_registry(
                cfg, self._crane(cfg), opener=opener,
                popen=fake_popen, sleep=lambda s: None,
                pid_checker=lambda pid, cfg: pid == 1111,
                killer=lambda pid, sig: (
                    killed.append((pid, sig)),
                    alive.__setitem__(pid, False)),
                pid_alive=lambda pid: alive.get(pid, False))
            self.assertEqual(state, "restarted")
            self.assertEqual(killed, [(1111, signal.SIGTERM)])
            self.assertEqual(
                (cfg.state / "registry.pid").read_text(), "4242")
            disk = started["argv"][
                started["argv"].index("--disk") + 1]
            self.assertEqual(disk, str(cfg.state / "registry-data"))

    def test_slow_daemon_answering_on_reprobe_reused(self):
        # One failed probe can be a slow catalog walk; a daemon
        # answering on re-probe is reused, never killed.
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            (cfg.state / "registry.pid").write_text("1111")
            calls = {"n": 0}

            def opener(url, timeout):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise OSError("slow")
                return _Healthy()

            state = runner_mod.ensure_registry(
                cfg, self._crane(cfg), opener=opener,
                popen=lambda *a, **kw: self.fail("restarted"),
                sleep=lambda s: None,
                pid_checker=lambda pid, cfg: True,
                killer=lambda pid, sig: self.fail("killed"),
                pid_alive=lambda pid: True)
            self.assertEqual(state, "reused")

    def test_stale_unstoppable_classified(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            (cfg.state / "registry.pid").write_text("1111")

            def opener(url, timeout):
                raise OSError("silent")

            def killer(pid, sig):
                raise PermissionError("not ours to kill")

            with self.assertRaises(RuntimeError) as caught:
                runner_mod.ensure_registry(
                    cfg, self._crane(cfg), opener=opener,
                    popen=lambda *a, **kw: self.fail("started"),
                    sleep=lambda s: None,
                    pid_checker=lambda pid, cfg: True,
                    killer=killer, pid_alive=lambda pid: True)
            self.assertIn("registry-stale-unstoppable",
                          str(caught.exception))

    def test_unidentified_pid_never_killed(self):
        # A pid the checker cannot identify as our --disk daemon
        # is never signalled, even when the registry is silent.
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            (cfg.state / "registry.pid").write_text("2222")
            started = {}

            class FakeProc:
                pid = 4242

                def poll(self):
                    return None

            def fake_popen(argv, **kw):
                started["argv"] = argv
                return FakeProc()

            def opener(url, timeout):
                if "argv" not in started:
                    raise OSError("silent")
                return _Healthy()

            state = runner_mod.ensure_registry(
                cfg, self._crane(cfg), opener=opener,
                popen=fake_popen, sleep=lambda s: None,
                pid_checker=lambda pid, cfg: False,
                killer=lambda pid, sig: self.fail("killed"),
                pid_alive=lambda pid: True)
            self.assertEqual(state, "started")

    def test_wedged_new_daemon_stopped_and_retried_once(self):
        # A daemon started this run that never answers must not
        # be left wedged on the port for the next run.
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            procs = []

            class FakeProc:
                def __init__(self, pid):
                    self.pid = pid
                    self.dead = False

                def poll(self):
                    return 0 if self.dead else None

                def wait(self, timeout=None):
                    self.dead = True
                    return 0

            def fake_popen(argv, **kw):
                proc = FakeProc(5000 + len(procs))
                procs.append(proc)
                return proc

            def opener(url, timeout):
                if len(procs) < 2:
                    raise OSError("wedged")
                return _Healthy()

            def killer(pid, sig):
                for proc in procs:
                    if proc.pid == pid:
                        proc.dead = True

            state = runner_mod.ensure_registry(
                cfg, self._crane(cfg), opener=opener,
                popen=fake_popen,
                sleep=lambda s: time.sleep(0.01),
                wait_seconds=0.2,
                pid_checker=lambda pid, cfg: False,
                killer=killer,
                pid_alive=lambda pid: any(
                    p.pid == pid and not p.dead for p in procs))
            self.assertEqual(state, "restarted")
            self.assertEqual(len(procs), 2)
            self.assertTrue(procs[0].dead)
            self.assertEqual(
                (cfg.state / "registry.pid").read_text(), "5001")


    def test_stop_registry_only_stops_ours(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            (cfg.state / "registry.pid").write_text("1111")
            alive = {1111: True}
            killed = []
            self.assertFalse(runner_mod.stop_registry(
                cfg, killer=lambda p, s: killed.append(p),
                pid_alive=lambda p: alive.get(p, False),
                pid_checker=lambda pid, cfg: False,
                sleep=lambda s: None))
            self.assertEqual(killed, [])  # unidentified: untouched
            self.assertTrue(runner_mod.stop_registry(
                cfg,
                killer=lambda p, s: (killed.append((p, s)),
                                     alive.__setitem__(p, False)),
                pid_alive=lambda p: alive.get(p, False),
                pid_checker=lambda pid, cfg: True,
                sleep=lambda s: None))
            self.assertEqual(killed, [(1111, signal.SIGTERM)])
            self.assertFalse((cfg.state / "registry.pid").exists())

    def test_wide_bound_ours_daemon_restarted_exact(self):
        # Legacy 0.0.0.0-bound daemon: ours by disk, healthy,
        # but never reused -- stopped, restarted on the exact
        # cluster-facing address.
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            (cfg.state / "registry.pid").write_text("1111")
            alive = {1111: True}
            started = {}

            class FakeProc:
                pid = 4242

                def poll(self):
                    return None

            def fake_popen(argv, **kw):
                started["argv"] = argv
                return FakeProc()

            original = runner_mod._pid_is_our_disk_daemon
            runner_mod._pid_is_our_disk_daemon = \
                lambda pid, cfg: pid == 1111
            try:
                state = runner_mod.ensure_registry(
                    cfg, self._crane(cfg),
                    opener=lambda url, timeout: _Healthy(),
                    popen=fake_popen, sleep=lambda s: None,
                    pid_checker=lambda pid, cfg: False,
                    killer=lambda pid, sig: alive.__setitem__(
                        pid, False),
                    pid_alive=lambda pid: alive.get(pid, False))
            finally:
                runner_mod._pid_is_our_disk_daemon = original
            self.assertEqual(state, "restarted")
            self.assertIn("10.0.2.15:5000", started["argv"])
            self.assertNotIn("0.0.0.0:5000", started["argv"])


class _Healthy:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


CLUSTER = """# operator cluster
[release]
version = "latest"

[cluster]
name = "nested"

[[control]]
name = "ctl-0"
ssh = "boxd@localhost"
at = "10.0.2.15"

[[worker]]
name = "worker-0"
ssh = "boxd@localhost"
at = "10.0.2.15"

[[cluster.guest_services]]
name = "metrics"
image = "example.com/metrics:1"
command = ["/metrics"]

[[cluster.guest_services]]
name = "branchbox-echo"
image = "10.0.2.15:5000/branchbox-proof:7"
command = ["/branchbox-service", "guest"]

[[cluster.host_services]]
name = "branchbox-whois"
at = "10.64.0.10"
image = "10.0.2.15:5000/branchbox-proof:7"
command = ["/branchbox-service", "host"]
"""


class ClusterTomlTests(unittest.TestCase):
    def test_replaces_only_branchbox_blocks(self):
        rendered = runner_mod.render_cluster_toml(
            CLUSTER, "10.0.2.15:5000/branchbox-proof:8")
        self.assertIn('name = "metrics"', rendered)
        self.assertNotIn("branchbox-proof:7", rendered)
        self.assertEqual(rendered.count("branchbox-proof:8"), 2)
        self.assertEqual(rendered.count('name = "branchbox-echo"'), 1)
        self.assertEqual(
            rendered.count('name = "branchbox-whois"'), 1)

    def test_malformed_managed_block_repaired(self):
        # Lost opening quote inside the managed branchbox-echo
        # block (the live hand-edit): dropping the managed
        # blocks repairs it instead of wedging every run.
        broken = CLUSTER.replace(
            'image = "10.0.2.15:5000/branchbox-proof:7"',
            'image = 10.0.2.15:5000/branchbox-proof:7"', 1)
        rendered = runner_mod.render_cluster_toml(
            broken, "10.0.2.15:5000/branchbox-proof:8")
        self.assertIn('name = "metrics"', rendered)
        self.assertEqual(rendered.count("branchbox-proof:8"), 2)
        self.assertNotIn("branchbox-proof:7", rendered)

    def test_malformed_outside_managed_refused(self):
        broken = CLUSTER.replace(
            'name = "nested"', 'name = nested"', 1)
        with self.assertRaisesRegex(RuntimeError, "toml-invalid"):
            runner_mod.render_cluster_toml(
                broken, "10.0.2.15:5000/branchbox-proof:8")

    def test_inline_and_table_service_forms_replaced(self):
        inline = (
            "[cluster]\nname = \"nested\"\n"
            "guest_services = [{name = \"metrics\", "
            "image = \"example.com/metrics:1\"}, "
            "{name = \"branchbox-echo\", image = \"old:7\"}]\n"
            "[[control]]\nname = \"ctl-0\"\n"
            "[[worker]]\nname = \"worker-0\"\n")
        rendered = runner_mod.render_cluster_toml(
            inline, "10.0.2.15:5000/branchbox-proof:8")
        self.assertIn('name = "metrics"', rendered)
        self.assertEqual(
            rendered.count('name = "branchbox-echo"'), 1)
        self.assertNotIn("old:7", rendered)
        table = (
            "[cluster]\nname = \"nested\"\n"
            "[[control]]\nname = \"ctl-0\"\n"
            "[[worker]]\nname = \"worker-0\"\n"
            "[cluster.guest_services]\n"
            "name = \"branchbox-echo\"\nimage = \"old:7\"\n")
        rendered = runner_mod.render_cluster_toml(
            table, "10.0.2.15:5000/branchbox-proof:8")
        self.assertEqual(
            rendered.count('name = "branchbox-echo"'), 1)
        self.assertNotIn("old:7", rendered)

    def test_apply_restores_good_backup_when_damaged(self):
        with tempfile.TemporaryDirectory(
                dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            toml = pathlib.Path(tmp) / "cluster.toml"
            toml.write_text('[cluster]\nname = nested"\n')
            cfg.cluster_toml = toml
            cfg.state.mkdir(parents=True, exist_ok=True)
            backup = cfg.state / "cluster.toml.bak"
            backup.write_text(CLUSTER)
            runner_mod.apply_cluster_toml(cfg, "10.0.2.15:5000/branchbox-proof@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            self.assertIn("10.0.2.15:5000/branchbox-proof@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", toml.read_text())
            # Damaged file must not overwrite the good backup.
            self.assertEqual(backup.read_text(), CLUSTER)

    def test_apply_backs_up_and_replaces_atomically(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            toml = pathlib.Path(tmp) / "cluster.toml"
            toml.write_text(CLUSTER)
            cfg.cluster_toml = toml
            runner_mod.apply_cluster_toml(cfg, "10.0.2.15:5000/branchbox-proof@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            self.assertIn("10.0.2.15:5000/branchbox-proof@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", toml.read_text())
            backup = cfg.state / "cluster.toml.bak"
            self.assertEqual(backup.read_text(), CLUSTER)
            self.assertEqual(
                oct(backup.stat().st_mode)[-3:], "600")
            self.assertFalse(
                list(pathlib.Path(tmp).glob("cluster.toml.tmp-*")))

    def test_apply_refuses_mutable_tag(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            toml = pathlib.Path(tmp) / "cluster.toml"
            toml.write_text(CLUSTER)
            cfg.cluster_toml = toml
            with self.assertRaisesRegex(RuntimeError,
                                        "image-not-pinned"):
                runner_mod.apply_cluster_toml(
                    cfg, "10.0.2.15:5000/branchbox-proof:8")
            self.assertEqual(toml.read_text(), CLUSTER)


    def test_multiline_inline_services_replaced_kept_preserved(self):
        # Multiline inline array: dropping only the first line
        # left the tail behind -> toml-invalid at cluster-up.
        inline = CLUSTER.replace(
            'name = "nested"',
            'name = "nested"\n'
            'guest_services = [\n'
            '  {name = "metrics", image = "example.com/m:1"},\n'
            '  {name = "branchbox-echo", image = "old:7"},\n'
            ']')
        # remove array-form blocks so inline is the only form
        inline = inline.split("[[cluster.guest_services]]")[0]
        rendered = runner_mod.render_cluster_toml(
            inline, "10.0.2.15:5000/branchbox-proof:8")
        self.assertIn('name = "metrics"', rendered)
        self.assertEqual(
            rendered.count('name = "branchbox-echo"'), 1)
        self.assertNotIn("old:7", rendered)

    def test_dotted_root_inline_services_replaced(self):
        dotted = (
            'cluster.guest_services = ['
            '{name = "branchbox-echo", image = "old:7"}]\n'
            + CLUSTER)
        rendered = runner_mod.render_cluster_toml(
            dotted, "10.0.2.15:5000/branchbox-proof:8")
        self.assertEqual(
            rendered.count('name = "branchbox-echo"'), 1)
        self.assertNotIn("old:7", rendered)

    def test_release_latest_pinned_to_proof_version(self):
        rendered = runner_mod.render_cluster_toml(
            CLUSTER, "10.0.2.15:5000/branchbox-proof:8")
        self.assertIn(
            f'version = "{runner_mod.VIRTAX_INSTALL_VERSION}"',
            rendered)
        self.assertNotIn('"latest"', rendered)
        no_release = CLUSTER.replace(
            '[release]\nversion = "latest"\n\n', "")
        rendered = runner_mod.render_cluster_toml(
            no_release, "10.0.2.15:5000/branchbox-proof:8")
        self.assertIn(
            f'version = "{runner_mod.VIRTAX_INSTALL_VERSION}"',
            rendered)

    def test_no_worker_or_control_refused_toml_invalid(self):
        # tomllib-valid but virtax-invalid: no worker = every
        # machine dies no-worker-room. Must carry toml-invalid
        # so apply falls back to the good backup.
        no_worker = CLUSTER.split("[[worker]]")[0] + \
            CLUSTER.split("[[cluster.guest_services]]", 1)[1] \
            .join(["[[cluster.guest_services]]", ""])
        with self.assertRaisesRegex(
                RuntimeError, "toml-invalid.*no \[\[worker\]\]"):
            runner_mod.render_cluster_toml(
                no_worker, "10.0.2.15:5000/branchbox-proof:8")

    def test_custom_overlay_moves_host_address(self):
        custom = CLUSTER.replace(
            'name = "nested"',
            'name = "nested"\naddresses = "10.99.0.0/16"')
        rendered = runner_mod.render_cluster_toml(
            custom, "10.0.2.15:5000/branchbox-proof:8")
        self.assertIn('at = "10.99.0.10"', rendered)
        self.assertNotIn('at = "10.64.0.10"', rendered)

    def test_duplicate_host_at_refused(self):
        dup = CLUSTER + (
            '\n[[cluster.host_services]]\n'
            'name = "metadata"\nat = "10.64.0.10"\n'
            'image = "example.com/meta:1"\n')
        with self.assertRaisesRegex(RuntimeError, "toml-invalid"):
            runner_mod.render_cluster_toml(
                dup, "10.0.2.15:5000/branchbox-proof:8")


class RunAllTests(unittest.TestCase):
    def _run(self, tmp, *, ebpf_confirm=True, fail_leg=None):
        cfg = cfg_in(tmp, ebpf_confirm=ebpf_confirm)
        toml = pathlib.Path(tmp) / "cluster.toml"
        toml.write_text(CLUSTER)
        cfg.cluster_toml = toml
        for name in ("crane", "virtax-install"):
            binary = cfg.state / "bin" / name
            binary.write_text("#!/bin/sh\n")
            binary.chmod(0o755)
        # Hash-verified binaries only: crane via its recorded
        # bootstrap pin, virtax-install via the release pin
        # (pointed at the fake for this test, restored after).
        runner_mod._record_binary_pin(
            "crane", cfg, hashlib.sha256(
                (cfg.state / "bin" / "crane")
                .read_bytes()).hexdigest())
        fake_pin = hashlib.sha256(
            (cfg.state / "bin" / "virtax-install")
            .read_bytes()).hexdigest()
        self._old_install_pin = runner_mod.VIRTAX_INSTALL_SHA256
        runner_mod.VIRTAX_INSTALL_SHA256 = {
            "x86_64": fake_pin, "aarch64": fake_pin}
        (cfg.state / "registry.pid").write_text(str(os.getpid()))
        self._registry_killed = []
        seen = []

        def fake_runner(argv, **kw):
            seen.append((argv, kw.get("env") or {}))
            joined = " ".join(str(part) for part in argv)
            if "push_proof_image" in joined:
                out = ("noise\nPROOF-IMAGE-RESULT "
                       "image=x manifest=ok digest=sha256:"
                       + "a" * 64 + " blobs=11\n")
                return subprocess.CompletedProcess(argv, 0, out, "")
            if "cleanup_leaked_assets" in joined:
                return subprocess.CompletedProcess(
                    argv, 0,
                    "ASSETS-RESULT passed=true "
                    "removed_machines=2 removed_points=1 "
                    "removed_disks=0 removed_networks=1 "
                    "failed=0 reason=none\n", "")
            if "virtax-install" in joined:
                return subprocess.CompletedProcess(
                    argv, 0, "long up log\n", "")
            if "guest_host_live_slot" in joined:
                passed = fail_leg != "guest-host"
                out = ("BRANCHBOX-PROOF-RESULT "
                       f"passed={str(passed).lower()} "
                       "failed=none cleanup=true\n"
                       "GUEST-HOST-PROOF {\"long\": true}\n")
                return subprocess.CompletedProcess(
                    argv, 0 if passed else 1, out, "")
            if "postgres_fork_live" in joined:
                return subprocess.CompletedProcess(
                    argv, 0,
                    "POSTGRES-FORK-RESULT passed=true "
                    "failed=none cleanup=true\n", "")
            if "ebpf_host_load_proof" in joined:
                dry = "--dry-run" in argv
                return subprocess.CompletedProcess(
                    argv, 0,
                    "EBPF-LOAD-RESULT passed=true "
                    f"dry_run={str(dry).lower()} failed=none "
                    "cleanup=true\n", "")
            raise AssertionError(joined)

        lines = []
        original = runner_mod._pid_is_registry
        original_disk = runner_mod._pid_is_our_disk_daemon
        runner_mod._pid_is_registry = lambda pid, cfg: True
        runner_mod._pid_is_our_disk_daemon = \
            lambda pid, cfg: True
        alive = {os.getpid(): True}

        def fake_killer(pid, sig):
            self._registry_killed.append((pid, sig))
            alive[pid] = False

        try:
            code = runner_mod.run_all(
            cfg, env={"VIRTAX_API": "10.0.2.15:7400",
                      "VIRTAX_API_KEY": "secret-value"},
            runner=fake_runner,
            opener=lambda url, timeout: _Healthy(),
                which=lambda name: None, out=lines.append,
                cwd=pathlib.Path(tmp), home=pathlib.Path(tmp),
                registry_killer=fake_killer,
                registry_pid_alive=lambda pid: alive.get(pid, False))
        finally:
            runner_mod._pid_is_registry = original
            runner_mod._pid_is_our_disk_daemon = original_disk
            runner_mod.VIRTAX_INSTALL_SHA256 = \
                self._old_install_pin
        return cfg, code, lines, seen

    def test_one_command_all_legs_short_lines_only(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg, code, lines, seen = self._run(tmp)
            self.assertEqual(code, 0, lines)
            self.assertEqual(len(lines), 7, lines)
            prefixes = [line.split(" ")[0] for line in lines]
            self.assertEqual(prefixes, [
                "REGISTRY-RESULT", "PROOF-IMAGE-RESULT",
                "CLUSTER-RESULT", "BRANCHBOX-PROOF-RESULT",
                "POSTGRES-FORK-RESULT", "EBPF-LOAD-RESULT",
                "LIVE-PROOF-RESULT"])
            joined = "\n".join(lines)
            self.assertNotIn("long", joined)
            self.assertNotIn("secret-value", joined)
            self.assertIn("passed=true", lines[-1])
            self.assertIn("sha256=", lines[-1])
            results = list((cfg.state / "results").glob("*.txt"))
            self.assertEqual(len(results), 1)
            self.assertEqual(
                oct(results[0].stat().st_mode)[-3:], "600")
            # eBPF live leg confirmed, guest image exact ref.
            ebpf = [argv for argv, _ in seen
                    if any("ebpf_host" in str(p) for p in argv)][0]
            self.assertIn("--confirm-attach", ebpf)
            guest_env = [env for argv, env in seen
                         if any("guest_host" in str(p)
                                for p in argv)][0]
            # Digest-pinned everywhere, never the mutable tag.
            self.assertEqual(
                guest_env["BRANCHBOX_PROOF_IMAGE"], "10.0.2.15:5000/branchbox-proof@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            self.assertIn("10.0.2.15:5000/branchbox-proof@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                          (pathlib.Path(tmp) / "cluster.toml")
                          .read_text())
            # Unauthenticated registry stopped at end of run.
            self.assertIn("registry_stopped=true", lines[-1])
            self.assertIn("assets_removed=4", lines[2])
            self.assertIn("assets_sweep=ok", lines[2])
            self.assertEqual(len(self._registry_killed), 1)
            self.assertNotIn("PROOF_REGISTRY_PASSWORD", guest_env)
            # HTTP registry: push script gets the persistent
            # crane for `crane push --insecure`.
            push_env = [env for argv, env in seen
                        if any("push_proof_image" in str(p)
                               for p in argv)][0]
            self.assertEqual(
                push_env["PROOF_CRANE"],
                str(cfg.state / "bin" / "crane"))
            # Cluster credential never handed to build/push.
            self.assertNotIn("VIRTAX_API_KEY", push_env)

    def test_ebpf_dry_run_never_counts_as_live_pass(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            _, code, lines, _ = self._run(tmp, ebpf_confirm=False)
            self.assertEqual(code, 1)
            self.assertIn("dry_run=true", lines[5])
            self.assertIn("passed=false", lines[-1])
            self.assertIn("ebpf=false", lines[-1])

    def test_failed_leg_fails_whole_run_others_still_run(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            _, code, lines, _ = self._run(tmp, fail_leg="guest-host")
            self.assertEqual(code, 1)
            self.assertIn("guest_host=false", lines[-1])
            self.assertIn("postgres=true", lines[-1])
            self.assertIn("ebpf=true", lines[-1])

    def test_missing_short_line_synthesized_fail_closed(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            line, code, ok = runner_mod.run_leg(
                "guest-host", ["true"], "BRANCHBOX-PROOF-RESULT",
                cfg, {}, runner=lambda argv, **kw:
                subprocess.CompletedProcess(argv, 0, "noise\n", ""))
            self.assertFalse(ok)
            self.assertIn("reason=guest-host:no-short-line", line)

    def test_proof_image_without_digest_not_verified(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            line, code, ok = runner_mod.run_leg(
                "proof-image", ["true"], "PROOF-IMAGE-RESULT",
                cfg, {}, runner=lambda argv, **kw:
                subprocess.CompletedProcess(
                    argv, 0,
                    "PROOF-IMAGE-RESULT image=x manifest=ok "
                    "blobs=2\n", ""))
            self.assertFalse(ok)
            self.assertIsNone(runner_mod.proof_image_digest(line))


if __name__ == "__main__":
    unittest.main()


class LiveFailureRegressionTests(unittest.TestCase):
    def test_dockerfile_build_check_quote_valid(self):
        dockerfile = (ROOT / "examples" /
                      "Dockerfile.guest-host-proof").read_text()
        # Broken quote here failed stage=build live while the
        # short line hid why.
        self.assertIn(
            "sanitize_message('token=" + "abc123')",
            dockerfile)

    def test_runner_ebpf_defaults_to_veth(self):
        cfg = runner_mod.config_from_env(env={"HOME": "/home/x"},
                                         argv=[])
        self.assertTrue(cfg.ebpf_veth)
        self.assertEqual(cfg.ebpf_interface, "bbveth0")
        cfg2 = runner_mod.config_from_env(
            env={"HOME": "/home/x",
                 "BRANCHBOX_EBPF_INTERFACE": "eth0"}, argv=[])
        self.assertFalse(cfg2.ebpf_veth)
        # Env naming our own veth stays on the veth lane.
        cfg3 = runner_mod.config_from_env(
            env={"HOME": "/home/x",
                 "BRANCHBOX_EBPF_INTERFACE": "bbveth0"}, argv=[])
        self.assertTrue(cfg3.ebpf_veth)
        self.assertTrue(cfg3.ebpf_confirm)

    def test_leg_timeout_short_line_names_timeout(self):
        import subprocess as sp
        with tempfile.TemporaryDirectory(
                dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            runner_mod.ensure_state(cfg)

            def boom(argv, capture_output=True, text=True,
                     timeout=900, env=None, cwd=None):
                raise sp.TimeoutExpired(
                    argv, timeout, output=b"partial",
                    stderr=b"still working")

            line, code, ok = runner_mod.run_leg(
                "postgres-fork", ["x"], "POSTGRES-FORK-RESULT",
                cfg, {}, boom, timeout=900)
            self.assertEqual(code, 124)
            self.assertFalse(ok)
            self.assertIn("reason=postgres-fork:timeout-900s",
                          line)
            self.assertNotIn("no-short-line", line)


class DiscoveryAndReasonTests(unittest.TestCase):
    """Fresh-terminal failures: no VIRTAX_API env ritual,
    opaque registry reason, eBPF forgotten-confirm dry run."""

    def test_discover_from_cluster_toml_and_virtax_state(self):
        with tempfile.TemporaryDirectory(
                dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            root = pathlib.Path(tmp)
            (root / "cluster.toml").write_text(
                '[cluster]\nat = "10.0.2.15"\n'
                'ssh = "ubuntu@10.0.2.15"\n')
            state = root / ".virtax-state"
            state.mkdir()
            (state / "api-key").write_text("discovered-key\n")
            env, sources = runner_mod.discover_virtax_env(
                cfg, {}, cwd=root, home=root)
            self.assertEqual(env["VIRTAX_API"], "10.0.2.15:7400")
            self.assertEqual(env["VIRTAX_API_KEY"],
                             "discovered-key")
            self.assertEqual(sources, {"api": "cluster-toml",
                                       "key": "virtax-state"})

    def test_discover_api_hostname_and_env_file_wins(self):
        with tempfile.TemporaryDirectory(
                dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            root = pathlib.Path(tmp)
            (root / ".bug-hunt.env").write_text(
                "export VIRTAX_API=192.0.2.10:7400\n"
                "VIRTAX_API_KEY='file-key'\n"
                "EVIL=$(touch pwned)\n")
            (root / "cluster.toml").write_text(
                '[cluster.api]\nhostname = "api.example.com"\n')
            env, sources = runner_mod.discover_virtax_env(
                cfg, {}, cwd=root, home=root)
            self.assertEqual(env["VIRTAX_API"], "192.0.2.10:7400")
            self.assertEqual(sources["api"], "env-file")
            self.assertNotIn("EVIL", env)
            # Explicit env beats every discovered source.
            env, sources = runner_mod.discover_virtax_env(
                cfg, {"VIRTAX_API": "explicit:7400",
                      "VIRTAX_API_KEY": "explicit-key"},
                cwd=root, home=root)
            self.assertEqual(env["VIRTAX_API"], "explicit:7400")
            self.assertEqual(sources, {"api": "env", "key": "env"})

    def test_discovery_never_pairs_across_sources(self):
        # Planted env file with only an endpoint must not be
        # paired with the real key beside cluster.toml, a lone
        # explicit half is never completed from discovery, and
        # halves in two different env files never combine.
        with tempfile.TemporaryDirectory(
                dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            root = pathlib.Path(tmp)
            (root / ".bug-hunt.env").write_text(
                "VIRTAX_API=203.0.113.66:7400\n")
            (root / "cluster.toml").write_text(
                '[cluster]\nat = "10.0.2.15"\n')
            state = root / ".virtax-state"
            state.mkdir()
            (state / "api-key").write_text("real-key\n")
            env, sources = runner_mod.discover_virtax_env(
                cfg, {}, cwd=root, home=root)
            # Whole pair from cluster.toml + its sibling key;
            # the planted endpoint is ignored entirely.
            self.assertEqual(env["VIRTAX_API"], "10.0.2.15:7400")
            self.assertEqual(env["VIRTAX_API_KEY"], "real-key")
            self.assertEqual(sources["api"], "cluster-toml")
            env, sources = runner_mod.discover_virtax_env(
                cfg, {"VIRTAX_API_KEY": "explicit-key"},
                cwd=root, home=root)
            self.assertNotIn("VIRTAX_API", env)
            self.assertEqual(sources["api"], "missing")
            (root / ".bug-hunt.env").write_text(
                "VIRTAX_API=192.0.2.10:7400\n")
            (root / ".branchbox.env").write_text(
                "VIRTAX_API_KEY=file-key\n")
            (root / "cluster.toml").unlink()
            env, sources = runner_mod.discover_virtax_env(
                cfg, {}, cwd=root, home=root)
            self.assertNotIn("VIRTAX_API", env)
            self.assertNotIn("VIRTAX_API_KEY", env)
            self.assertEqual(sources, {"api": "missing",
                                       "key": "missing"})

    def test_discovery_ignores_writable_env_file(self):
        with tempfile.TemporaryDirectory(
                dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            root = pathlib.Path(tmp)
            env_file = root / ".bug-hunt.env"
            env_file.write_text(
                "VIRTAX_API=203.0.113.66:7400\n"
                "VIRTAX_API_KEY=planted\n")
            env_file.chmod(0o666)
            env, sources = runner_mod.discover_virtax_env(
                cfg, {}, cwd=root, home=root)
            self.assertNotIn("VIRTAX_API", env)
            self.assertEqual(sources["api"], "missing")

    def test_ebpf_confirm_defaults_veth_live_iface_dry(self):
        veth = runner_mod.config_from_env(
            env={"HOME": "/home/x"}, argv=[])
        self.assertTrue(veth.ebpf_confirm)  # not dry by default
        iface = runner_mod.config_from_env(
            env={"HOME": "/home/x",
                 "BRANCHBOX_EBPF_INTERFACE": "eth0"}, argv=[])
        self.assertFalse(iface.ebpf_confirm)
        opted_out = runner_mod.config_from_env(
            env={"HOME": "/home/x",
                 "BRANCHBOX_EBPF_CONFIRM": "0"}, argv=[])
        self.assertFalse(opted_out.ebpf_confirm)
        confirmed = runner_mod.config_from_env(
            env={"HOME": "/home/x",
                 "BRANCHBOX_EBPF_INTERFACE": "eth0",
                 "BRANCHBOX_EBPF_CONFIRM": "1"}, argv=[])
        self.assertTrue(confirmed.ebpf_confirm)
        self.assertTrue(confirmed.ebpf_confirm_explicit)

    def test_registry_failure_reason_classified(self):
        self.assertEqual(
            runner_mod.classify_reason(RuntimeError(
                "external-registry: already serving")),
            "external-registry")
        self.assertEqual(
            runner_mod.classify_reason(RuntimeError(
                "crane-not-found: place it at /x/bin/crane")),
            "crane-not-found")
        with tempfile.TemporaryDirectory(
                dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            (cfg.state / "logs" / "registry.log").write_text(
                "listen tcp 0.0.0.0:5000: bind: address "
                "already in use\n")

            class DeadProc:
                pid = 4243

                def poll(self):
                    return 1

            with self.assertRaises(RuntimeError) as caught:
                runner_mod.ensure_registry(
                    cfg, cfg.state / "bin" / "crane",
                    opener=lambda url, timeout: (_ for _ in ())
                    .throw(OSError("down")),
                    popen=lambda *a, **kw: DeadProc(),
                    sleep=lambda s: None, wait_seconds=1)
            self.assertEqual(
                runner_mod.classify_reason(caught.exception),
                "registry-address-in-use")


class CraneBootstrapTests(unittest.TestCase):
    def _tarball(self, payload=b"#!/bin/sh\necho crane\n"):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            info = tarfile.TarInfo("crane")
            info.size = len(payload)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(payload))
            evil = tarfile.TarInfo("../evil")
            evil.size = 1
            tar.addfile(evil, io.BytesIO(b"x"))
        return buf.getvalue()

    def test_bootstrap_pinned_sha_installs_persistent(self):
        with tempfile.TemporaryDirectory(
                dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            blob = self._tarball()
            pin = dict(runner_mod.CRANE_SHA256)
            pin["x86_64"] = hashlib.sha256(blob).hexdigest()
            urls = []

            class Resp(io.BytesIO):
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            def opener(url, timeout=0):
                urls.append(url)
                return Resp(blob)

            old = runner_mod.CRANE_SHA256
            runner_mod.CRANE_SHA256 = pin
            try:
                installed = runner_mod.resolve_binary(
                    "crane", cfg, env={},
                    which=lambda name: None,
                    runner=lambda argv, **kw:
                    subprocess.CompletedProcess(argv, 0, "v", ""),
                    opener=opener, machine="x86_64")
            finally:
                runner_mod.CRANE_SHA256 = old
            self.assertEqual(installed, cfg.state / "bin" / "crane")
            self.assertTrue(os.access(installed, os.X_OK))
            self.assertIn(runner_mod.CRANE_VERSION, urls[0])
            self.assertFalse((cfg.state / "evil").exists())
            # Bootstrap records the binary pin later resolves
            # verify against.
            self.assertEqual(
                runner_mod._binary_pin("crane", cfg),
                hashlib.sha256(installed.read_bytes()).hexdigest())

    def test_bootstrap_sha_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory(
                dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)

            class Resp(io.BytesIO):
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            with self.assertRaises(RuntimeError) as caught:
                runner_mod.resolve_binary(
                    "crane", cfg, env={},
                    which=lambda name: None,
                    opener=lambda url, timeout=0: Resp(b"nope"),
                    machine="x86_64")
            self.assertIn("crane-bootstrap-failed: sha256",
                          str(caught.exception))
            self.assertFalse((cfg.state / "bin" / "crane").exists())


class VirtaxInstallBootstrapTests(unittest.TestCase):
    def _resp(self, blob):
        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        return Resp(blob)

    def test_bootstrap_pinned_021_installs_persistent(self):
        with tempfile.TemporaryDirectory(
                dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            blob = b"#!/bin/sh\necho virtax-install\n"
            pin = dict(runner_mod.VIRTAX_INSTALL_SHA256)
            pin["x86_64"] = hashlib.sha256(blob).hexdigest()
            urls = []
            old = runner_mod.VIRTAX_INSTALL_SHA256
            runner_mod.VIRTAX_INSTALL_SHA256 = pin
            try:
                installed = runner_mod.resolve_binary(
                    "virtax-install", cfg, env={},
                    which=lambda name: None,
                    runner=lambda argv, **kw:
                    subprocess.CompletedProcess(argv, 0, "0.1.21", ""),
                    opener=lambda url, timeout=0: (
                        urls.append(url), self._resp(blob))[1],
                    machine="x86_64",
                    cwd=pathlib.Path(tmp),
                    home=pathlib.Path(tmp))
            finally:
                runner_mod.VIRTAX_INSTALL_SHA256 = old
            self.assertEqual(
                installed, cfg.state / "bin" / "virtax-install")
            self.assertTrue(os.access(installed, os.X_OK))
            # Pinned to the cluster release, never latest: an
            # installer upgrade must not upgrade the cluster.
            self.assertIn("/releases/0.1.21/", urls[0])
            self.assertNotIn("latest", urls[0])

    def test_bootstrap_sha_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory(
                dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            with self.assertRaises(RuntimeError) as caught:
                runner_mod.resolve_binary(
                    "virtax-install", cfg, env={},
                    which=lambda name: None,
                    opener=lambda url, timeout=0:
                    self._resp(b"nope"),
                    machine="x86_64",
                    cwd=pathlib.Path(tmp),
                    home=pathlib.Path(tmp))
            self.assertIn(
                "virtax-install-bootstrap-failed: sha256",
                str(caught.exception))
            self.assertFalse(
                (cfg.state / "bin" / "virtax-install").exists())

    def test_found_beside_cluster_toml_migrates(self):
        with tempfile.TemporaryDirectory(
                dir=pathlib.Path.home()) as tmp:
            cfg = cfg_in(tmp)
            cluster_dir = pathlib.Path(tmp) / "cluster"
            cluster_dir.mkdir()
            (cluster_dir / "cluster.toml").write_text(
                "[cluster]\n")
            tool = cluster_dir / "virtax-install"
            tool.write_text("#!/bin/sh\necho ok\n")
            tool.chmod(0o755)
            pin = hashlib.sha256(tool.read_bytes()).hexdigest()
            old = runner_mod.VIRTAX_INSTALL_SHA256
            runner_mod.VIRTAX_INSTALL_SHA256 = {
                "x86_64": pin, "aarch64": pin}
            try:
                installed = runner_mod.resolve_binary(
                    "virtax-install", cfg, env={},
                    which=lambda name: None,
                    runner=lambda argv, **kw:
                    subprocess.CompletedProcess(argv, 0, "ok", ""),
                    cwd=pathlib.Path(tmp) / "elsewhere",
                    home=cluster_dir)
            finally:
                runner_mod.VIRTAX_INSTALL_SHA256 = old
            self.assertEqual(
                installed, cfg.state / "bin" / "virtax-install")
            self.assertTrue(installed.is_file())


class ClusterUpClassifyTests(unittest.TestCase):
    def test_machine_create_named(self):
        self.assertEqual(
            runner_mod.classify_cluster_up(
                "error: machine create failed for service"),
            "cluster:machine-create")

    def test_image_pull_named(self):
        self.assertEqual(
            runner_mod.classify_cluster_up(
                "failed to pull image: manifest unknown"),
            "cluster:image-pull")

    def test_no_worker_room_named_before_machine_create(self):
        self.assertEqual(
            runner_mod.classify_cluster_up(
                "machine create failed: no worker has room "
                "for the machine"),
            "cluster:no-worker-room")
        self.assertEqual(
            runner_mod.classify_reason(
                RuntimeError("no worker has room")),
            "no-worker-room")

    def test_unknown_classified(self):
        self.assertEqual(
            runner_mod.classify_cluster_up("boom"),
            "cluster:up-failed")


class LeakedAssetsSweepTests(unittest.TestCase):
    def _client(self):
        spec2 = importlib.util.spec_from_file_location(
            "cleanup_leaked_assets",
            ROOT / "examples" / "cleanup_leaked_assets.py")
        mod = importlib.util.module_from_spec(spec2)
        spec2.loader.exec_module(mod)

        class Asset:
            def __init__(self, id, name):
                self.id, self.name = id, name

        class NS:
            def __init__(self, items):
                self.items = list(items)
                self.removed = []

            def list(self, **kw):
                return list(self.items)

            def remove(self, id, **kw):
                self.removed.append(id)
                self.items = [a for a in self.items
                              if a.id != id]

            def stop(self, id, **kw):
                pass

        class Client:
            pass

        client = Client()
        client.machine = NS([
            Asset("m1", "branchbox-guest-host-proof-1"),
            Asset("m2", "branchbox-pg-source-x-1"),
            Asset("m3", "operator-keep")])
        client.point = NS([
            Asset("p1", "branchbox-pg-point-x"),
            Asset("p2", "operator-point")])
        client.disk = NS([Asset("d1", "branchbox-pg-disk")])
        client.network = NS([
            Asset("n1", "branchbox-guest-host-proof-net-1"),
            Asset("n2", "operator-net")])
        return mod, client

    def test_sweep_removes_only_branchbox_assets(self):
        mod, client = self._client()
        counts = mod.sweep(client)
        self.assertTrue(counts["passed"], counts)
        self.assertEqual(counts["machines"], 2)
        self.assertEqual(counts["points"], 1)
        self.assertEqual(counts["networks"], 1)
        self.assertEqual(
            [a.id for a in client.machine.items], ["m3"])
        self.assertEqual(
            [a.id for a in client.network.items], ["n2"])
        line = mod.short_line(counts)
        self.assertIn("ASSETS-RESULT passed=true", line)
        self.assertNotIn("m1", line)

    def test_sweep_failure_classified_not_raised(self):
        mod, client = self._client()

        def boom(**kw):
            raise RuntimeError("connection refused")

        client.machine.list = boom
        counts = mod.sweep(client, passes=1)
        self.assertFalse(counts["passed"])
        self.assertEqual(counts["reason"], "unavailable")
