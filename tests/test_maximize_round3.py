"""Maximize round 3 regressions: dependency CVE floors, exact CI
pins, test/build/publish split + attestation, deterministic SBOM,
dashboard snapshot caps, bounded config/descriptor reads."""
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


csc = _load("check_supply_chain_r3", "scripts/check_supply_chain.py")
sbom = _load("generate_sbom", "scripts/generate_sbom.py")
PUBLISH = (ROOT / "docs/workflows/publish-pypi.yml").read_text()
CI = (ROOT / "docs/workflows/ci.yml").read_text()


class TestDependencyFloors(unittest.TestCase):
    def test_vulnerable_floors_rejected(self):
        text = (ROOT / "pyproject.toml").read_text()
        self.assertEqual(csc.check_pyproject(text), [])
        for old in ('"grpcio>=1.60,<2"', '"protobuf>=4.25,<7"'):
            bad = text.replace(
                '"grpcio>=1.86.1,<2"' if "grpcio" in old
                else '"protobuf>=6.33.5,<7"', old)
            self.assertTrue(
                any("security floor" in e
                    for e in csc.check_pyproject(bad)), old)

    def test_requirements_ci_exact_and_above_floors(self):
        text = (ROOT / "requirements-ci.txt").read_text()
        self.assertEqual(csc.check_requirements_ci(text), [])
        self.assertTrue(csc.check_requirements_ci(
            text.replace("grpcio==1.86.1", "grpcio==1.86.0")))
        self.assertTrue(csc.check_requirements_ci(
            text.replace("protobuf==6.33.6", "protobuf>=6.33.5,<7")))
        self.assertTrue(csc.check_requirements_ci(
            text.replace("build==1.2.2\n", "")))

    def test_workflows_install_only_exact_pins(self):
        for text in (CI, PUBLISH):
            self.assertIn("pip install -r requirements-ci.txt", text)
            self.assertNotIn("grpcio>=", text)
        bad = CI.replace("-r requirements-ci.txt",
                         '"grpcio>=1.86.1,<2"', 1)
        self.assertTrue(any("exact-pinned" in e for e in
                            csc.check_workflow("ci.yml", bad)))


class TestPublishSplit(unittest.TestCase):
    def test_prepared_publish_split_passes(self):
        self.assertEqual(csc.check_publish_gate(PUBLISH), [])

    def test_publish_job_checkout_or_build_rejected(self):
        for needle in ("      - uses: actions/checkout@"
                       "3d3c42e5aac5ba805825da76410c181273ba90b1"
                       " # v7.0.1\n",
                       "      - run: python -m build\n"):
            bad = PUBLISH.replace(
                "      - name: Publish to PyPI\n",
                needle + "      - name: Publish to PyPI\n", 1)
            self.assertTrue(csc.check_publish_gate(bad), needle)

    def test_build_job_environment_rejected(self):
        bad = PUBLISH.replace("    needs: test\n",
                              "    needs: test\n"
                              "    environment: pypi\n", 1)
        self.assertTrue(any("environment" in e for e in
                            csc.check_publish_gate(bad)))

    def test_missing_attestation_rejected(self):
        bad = PUBLISH.replace("attest-build-provenance@",
                              "removed-action@")
        self.assertTrue(any("attestation" in e for e in
                            csc.check_publish_gate(bad)))


class TestSbom(unittest.TestCase):
    def test_sbom_deterministic_and_honest_scope(self):
        first = sbom.build_sbom(ROOT)
        second = sbom.build_sbom(ROOT)
        self.assertEqual(first, second)
        self.assertEqual(first["bomFormat"], "CycloneDX")
        names = {c["name"]: c.get("version")
                 for c in first["components"]}
        self.assertEqual(names["grpcio"], "1.86.1")
        self.assertEqual(names["protobuf"], "6.33.6")
        scope = first["metadata"]["properties"][0]["value"]
        self.assertIn("not a resolved transitive graph", scope)
        descriptor = [c for c in first["components"]
                      if c["name"].endswith("descriptor.bin")][0]
        self.assertEqual(len(descriptor["hashes"][0]["content"]), 64)

    def test_sbom_cli_and_missing_dist_fails_closed(self):
        out = subprocess.run(
            [sys.executable, "scripts/generate_sbom.py"],
            cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        json.loads(out.stdout)
        bad = subprocess.run(
            [sys.executable, "scripts/generate_sbom.py",
             "dist/nope.whl"],
            cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("passed=false", bad.stderr)


class TestDashboardCaps(unittest.TestCase):
    def test_crafted_snapshot_bounded(self):
        from branchbox.server import _coerce, prometheus
        branches = {
            f"b{i}-" + "x" * 400: {
                "egress": "off", "state": "running",
                "timeline": [{"label": "s"}] * 5000}
            for i in range(2000)}
        snap = _coerce({"branches": branches,
                        "events": [{"seq": i} for i in range(5000)]})
        self.assertEqual(snap["branch_count"], 2000)
        self.assertLessEqual(len(snap["branches"]), 512)
        self.assertLessEqual(len(snap["events"]), 512)
        for name, row in snap["branches"].items():
            self.assertLessEqual(len(name), 256)
            self.assertLessEqual(len(row["timeline"]), 512)
        metrics = prometheus({"branches": branches})
        self.assertLess(metrics.count("branchbox_branch_execs"), 600)
        for line in metrics.splitlines():
            self.assertLess(len(line), 1024)


class TestBoundedReads(unittest.TestCase):
    def test_oversized_host_config_refused(self):
        from virtax.runtime import host_service_runtime
        from virtax.errors import VirtaxError
        with tempfile.TemporaryDirectory() as tmp:
            cfg = pathlib.Path(tmp) / "config.json"
            cfg.write_bytes(b'{"x":"' + b"a" * (1 << 20) + b'"}')
            with self.assertRaises(VirtaxError):
                host_service_runtime(args=[
                    "--listen=127.0.0.1:1", f"--config={cfg}",
                     "--worker=/tmp/w.sock"])


if __name__ == "__main__":
    unittest.main()
