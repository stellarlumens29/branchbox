"""Audit gate/CI hardening: attestation identity binding, truncated
review refusal, keep TOCTOU freeze, snapshot re-stat, SHA-pinned CI
+ publish test gate + dependency bounds, eBPF targeted detach,
dashboard connection cap + TLS warning, CLI state validation,
boot-disk identification, bounded stream queues."""
import copy
import importlib.util
import json
import pathlib
import re
import socket
import sys
import tempfile
import threading
import unittest
import warnings
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from branchbox import Branchbox
from branchbox.cli import _load_state
from branchbox.server import MAX_CONNECTIONS, make_server
from branchbox.systems import ebpf_loader_plan
from virtax import connect
from virtax.client import Disks, Images, Machines
from virtax.models import FsEntry
from virtax.streams import MAX_QUEUE_ITEMS, _QueueIterable
from virtax.testing import InMemoryControl

spec = importlib.util.spec_from_file_location(
    "ebpf_host_load_proof", ROOT / "examples" / "ebpf_host_load_proof.py")
ebpf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ebpf)


def make():
    control = InMemoryControl()
    box = Branchbox(connect(transport=control))
    sandbox = box.sandbox("docker.io/library/alpine:3.20",
                          command=["sleep", "infinity"])
    return control, box, sandbox


class AttestationIdentityTest(unittest.TestCase):
    def test_identity_fields_bound(self):
        _, box, sandbox = make()
        branch = box.fork(box.checkpoint(sandbox), 1)[0]
        box.run_transactional(branch, ["true"], label="a")
        bundle = box.attestation(branch)
        self.assertTrue(Branchbox.verify_attestation(bundle))
        for field_name, forged in (
                ("branch", "branch-9"), ("machine", "mch_forged"),
                ("point", "pnt_forged"), ("parent", "someone"),
                ("egress", "open"), ("verified", False),
                ("marker_sha256", "0" * 64), ("network", "elsewhere"),
                ("state", "hibernated"), ("execs", 999)):
            tampered = copy.deepcopy(bundle)
            tampered[field_name] = forged
            self.assertFalse(
                Branchbox.verify_attestation(tampered), field_name)

    def test_v1_and_type_games_rejected(self):
        _, box, sandbox = make()
        branch = box.fork(box.checkpoint(sandbox), 1)[0]
        bundle = box.attestation(branch)
        legacy = copy.deepcopy(bundle)
        del legacy["version"]
        self.assertFalse(Branchbox.verify_attestation(legacy))
        for field_name, forged in (("verified", "true"),
                                   ("execs", True),
                                   ("branch", "")):
            tampered = copy.deepcopy(bundle)
            tampered[field_name] = forged
            self.assertFalse(
                Branchbox.verify_attestation(tampered), field_name)


class ReviewGateTest(unittest.TestCase):
    def test_truncated_file_cannot_be_reviewed_or_kept(self):
        _, box, sandbox = make()
        fs = box.client.machine.fs
        fs.mkdir(sandbox, "/w")
        fs.write(sandbox, "/w/big", b"x" * 100)
        left, right = box.fork(box.checkpoint(sandbox), 2)
        with self.assertRaisesRegex(ValueError, "unhashed"):
            box.review(left, right, "/w", max_hash_bytes=10)
        review = box.review(left, right, "/w", max_hash_bytes=1000)
        # Same-size swap + a keep-time bound that would truncate:
        # the gate must refuse, not compare sizes.
        fs.write(right.machine, "/w/big", b"y" * 100)
        with self.assertRaisesRegex(ValueError, "unhashed"):
            box.keep_approved(right, review, approved_by="stellar",
                              max_hash_bytes=10)

    def test_keep_freezes_winner_no_wake_window(self):
        _, box, sandbox = make()
        fs = box.client.machine.fs
        fs.mkdir(sandbox, "/w")
        fs.write(sandbox, "/w/x", b"1")
        left, right = box.fork(box.checkpoint(sandbox), 2)
        review = box.hold_for_review(left, right, root="/w")
        self.assertEqual(right.state, "hibernated")
        kept = box.keep_approved(right, review, approved_by="stellar")
        # Still frozen after the keep: no agent ran between the
        # digest check and the losers' discard.
        self.assertEqual(kept.state, "hibernated")
        box.wake(kept)
        self.assertEqual(kept.state, "running")

    def test_snapshot_restat_catches_swap(self):
        _, box, sandbox = make()
        fs = box.client.machine.fs
        fs.mkdir(sandbox, "/w")
        fs.write(sandbox, "/w/x", b"1234")
        branch = box.fork(box.checkpoint(sandbox), 1)[0]
        real_list = fs.list
        calls = {"n": 0}

        def swapping_list(machine, path):
            calls["n"] += 1
            if calls["n"] > 1:  # re-list verification pass
                return [FsEntry(name="x", path="/w/x", type="symlink",
                                size=4, symlink="/etc/passwd")]
            return real_list(machine, path)

        fs.list = swapping_list
        try:
            with self.assertRaisesRegex(ValueError, "TOCTOU"):
                box.snapshot(branch, "/w")
        finally:
            fs.list = real_list


class CiSupplyChainTest(unittest.TestCase):
    # Prepared workflow copies (docs/workflows/) are the contract;
    # activation on the remote is pending workflow scope and
    # disclosed there. Asserting the unpushed local .github state
    # made a fresh clone red, which is how this was caught.
    def test_all_actions_sha_pinned(self):
        workflows = sorted((ROOT / "docs" / "workflows").glob("*.yml"))
        self.assertTrue(workflows)
        for path in workflows:
            for line in path.read_text().splitlines():
                if "uses:" in line:
                    self.assertRegex(
                        line, r"uses: [\w./-]+@[0-9a-f]{40} # ",
                        f"{path.name}: {line.strip()}")

    def test_publish_gated_on_tests_and_bounds(self):
        publish = (ROOT / "docs" / "workflows"
                   / "publish-pypi.yml").read_text()
        local = ROOT / ".github" / "workflows" / "publish-pypi.yml"
        if local.exists() and "needs: test" in local.read_text():
            # Prepared copy is the source of truth and may be
            # ahead of local; local-only lines must not be lost.
            missing = [ln for ln in local.read_text().splitlines()
                       if ln.strip()
                       and ln not in publish.splitlines()]
            self.assertEqual(missing, [])
        self.assertIn("needs: test", publish)
        self.assertIn("python -m unittest discover", publish)
        self.assertIn("use-canonical-image: true", publish)
        self.assertNotIn("pip install --upgrade pip", publish)
        pyproject = (ROOT / "pyproject.toml").read_text()
        for bound in ('"grpcio>=1.60,<2"', '"protobuf>=4.25,<7"',
                      '"grpcio-tools>=1.60,<2"',
                      '"setuptools>=68,<100"'):
            self.assertIn(bound, pyproject)
        self.assertTrue((ROOT / ".github" / "dependabot.yml").exists())


class EbpfTargetedDetachTest(unittest.TestCase):
    def test_detach_only_our_pref_handle(self):
        calls = []

        class Done:
            returncode = 0
            stdout = ("filter protocol all pref 100 bpf chain 0\n"
                      "filter protocol all pref 100 bpf chain 0 "
                      "handle 0x1 other_tenant\n")
            stderr = ""

        def runner(argv, **kw):
            calls.append(argv)
            return Done()

        result = {"errors": {}}
        detached, cleanup = ebpf._detach("eth0", True, runner, result)
        # Other tenant's filter remains; ours is gone: cleanup pass.
        self.assertTrue(detached and cleanup)
        delete = [c for c in calls if c[:3] == ["tc", "filter", "del"]]
        self.assertEqual(len(delete), 1)
        self.assertIn("pref", delete[0])
        self.assertIn(ebpf.FILTER_PREF, delete[0])
        self.assertIn(ebpf.FILTER_HANDLE, delete[0])
        plan = ebpf_loader_plan("eth0")
        self.assertTrue(any("filter del" in step
                            and "pref 49151" in step
                            and "0xbb01" in step for step in plan))
        self.assertFalse(any(step.rstrip().endswith("egress")
                             and "del" in step for step in plan))


class DashboardCapTest(unittest.TestCase):
    def stub_box(self):
        return SimpleNamespace(
            branches={}, events=lambda since=0, limit=200: [],
            meter_summary=lambda: {"branches": {}, "branch_count": 0,
                                   "execs": 0, "input_bytes": 0,
                                   "output_bytes": 0,
                                   "wall_seconds": 0})

    def test_connection_cap_503(self):
        server = make_server(self.stub_box(), max_connections=1)
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            self.assertTrue(
                server._connection_slots.acquire(blocking=False))
            try:
                with socket.create_connection(
                        server.server_address, timeout=5) as sock:
                    sock.sendall(b"GET /healthz HTTP/1.1\r\n"
                                 b"Host: 127.0.0.1\r\n\r\n")
                    response = sock.recv(4096)
                self.assertIn(b"503", response)
            finally:
                server._connection_slots.release()
        finally:
            server.shutdown()
            server.server_close()

    def test_non_loopback_plain_http_warns(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            server = make_server(self.stub_box(), host="0.0.0.0",
                                 token="x" * 20)
            server.server_close()
        self.assertTrue(any("plain HTTP" in str(w.message)
                            for w in caught))
        self.assertGreaterEqual(MAX_CONNECTIONS, 1)
        with self.assertRaises(ValueError):
            make_server(self.stub_box(), max_connections=0)


class CliStateValidationTest(unittest.TestCase):
    def write(self, directory, payload):
        path = pathlib.Path(directory) / "state.json"
        path.write_text(payload if isinstance(payload, str)
                        else json.dumps(payload))
        return str(path)

    def base(self):
        return {"version": 1, "fake": False, "network_id": None,
                "sandbox_id": None, "point_id": None, "branches": {},
                "fake_control": None}

    def branch(self, **over):
        saved = {"machine_id": "mch_1", "point_id": "pnt_1",
                 "egress": "off", "created_at": 0, "expires_at": None,
                 "execs": 0, "input_bytes": 0, "output_bytes": 0,
                 "wall_seconds": 0, "verified": True,
                 "marker_sha256": "a" * 64, "parent": None,
                 "state": "running", "last_activity": 0,
                 "timeline": [], "egress_value": False,
                 "network_name": None, "network_id": None,
                 "own_network": False}
        saved.update(over)
        return saved

    def test_valid_state_loads(self):
        with tempfile.TemporaryDirectory() as d:
            state = self.base()
            state["branches"] = {"branch-0": self.branch()}
            self.assertEqual(
                list(_load_state(self.write(d, state), False)
                     ["branches"]), ["branch-0"])

    def test_tampered_states_rejected(self):
        variants = []
        state = self.base(); state["version"] = 2; variants.append(state)
        state = self.base(); state["fake"] = "false"; variants.append(state)
        state = self.base()
        state["branches"] = {"b": self.branch(verified="false")}
        variants.append(state)
        state = self.base()  # label off, wire value open
        state["branches"] = {"b": self.branch(egress_value=True)}
        variants.append(state)
        state = self.base()
        state["branches"] = {"b": self.branch(marker_sha256="zz")}
        variants.append(state)
        state = self.base()
        state["branches"] = {"b": self.branch(execs=-1)}
        variants.append(state)
        state = self.base()
        state["branches"] = {"b": self.branch(
            timeline=[{"label": "x", "evil": 1}])}
        variants.append(state)
        state = self.base(); state["fake_control"] = {}
        variants.append(state)
        with tempfile.TemporaryDirectory() as d:
            for variant in variants:
                with self.assertRaises(SystemExit, msg=str(variant)):
                    _load_state(self.write(d, variant), False)
            nan_state = json.dumps(self.base()).replace(
                '"point_id": null', '"point_id": NaN')
            with self.assertRaises(SystemExit):
                _load_state(self.write(d, nan_state), False)


class BootDiskAndQueueTest(unittest.TestCase):
    def machines(self, devices, left):
        calls = []

        class Transport:
            def unary(self, service, method, request):
                calls.append((service, method, request))
                if (service, method) == ("Machine", "Remove"):
                    return {"removed": "mch_1", "left": left}
                return {}

        machines = Machines(Transport(), points=None)
        machines.get = lambda machine: SimpleNamespace(
            devices=devices)
        return machines, calls

    def test_boot_disk_by_name_not_first_left(self):
        devices = [{"block": {"name": "data", "disk": "dsk_data"}},
                   {"block": {"name": "boot", "disk": "dsk_boot"}}]
        machines, calls = self.machines(
            devices, ["dsk_data", "dsk_boot"])
        result = machines.remove("mch_1", disks="boot")
        self.assertEqual(result["disks"], ["dsk_boot"])
        self.assertEqual(result["left"], ["dsk_data"])
        deleted = [c[2]["disk"] for c in calls
                   if c[:2] == ("Disk", "Remove")]
        self.assertEqual(deleted, ["dsk_boot"])

    def test_unknown_boot_deletes_nothing_and_bad_arg_refused(self):
        machines, calls = self.machines(
            [{"block": {"name": "data", "disk": "dsk_data"}}],
            ["dsk_data"])
        result = machines.remove("mch_1", disks="boot")
        self.assertEqual(result["disks"], [])
        self.assertEqual(result["left"], ["dsk_data"])
        with self.assertRaises(Exception):
            machines.remove("mch_1", disks="everything")

    def test_disk_size_bounds_and_point_boot(self):
        disks = Disks(SimpleNamespace(
            unary=lambda *a: {"id": "dsk_1"}))
        for bad in (0, -1, True, 17 * 1024 ** 4, "10G"):
            with self.assertRaises(Exception, msg=repr(bad)):
                disks.create(size=bad)
            with self.assertRaises(Exception, msg=repr(bad)):
                disks.grow("dsk_1", size=bad)
        images = Images(SimpleNamespace(), disks,
                        SimpleNamespace(ready=lambda point, timeout=None:
                                        SimpleNamespace(
                                            id="pnt_1", disks={},
                                            kind="point")))
        with self.assertRaises(Exception):
            images.point("pnt_1")

    def test_queues_bounded_and_close_unblocks(self):
        queue = _QueueIterable()
        self.assertEqual(queue._q.maxsize, MAX_QUEUE_ITEMS)
        small = _QueueIterable(maxsize=1)
        self.assertTrue(small.push("a"))
        outcome = []
        thread = threading.Thread(
            target=lambda: outcome.append(small.push("b")),
            daemon=True)
        thread.start()
        thread.join(timeout=0.3)
        self.assertTrue(thread.is_alive())  # backpressure, not growth
        small.close()
        thread.join(timeout=5)
        self.assertEqual(outcome, [False])


if __name__ == "__main__":
    unittest.main()
