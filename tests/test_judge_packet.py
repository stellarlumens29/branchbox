"""Judge packet: benchmark table honesty + quickstart smoke."""
import asyncio
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "examples" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BenchmarkTableTest(unittest.TestCase):
    def test_rows_match_captured_proof_page(self):
        table = load("benchmark_table")
        proof = (ROOT / "docs" / "BOXD_PROOF.md").read_text()
        for operation, n, mn, mean, mx in table.ROWS:
            self.assertIn(
                f"| {operation} | {n} | {mn:.3f} s | {mean:.3f} s "
                f"| {mx:.3f} s |", proof)

    def test_render_labels_source_and_no_rivals(self):
        table = load("benchmark_table")
        text = table.render_markdown()
        self.assertIn("Existing captured data only", text)
        self.assertIn("no rival numbers", text)
        self.assertIn("| fork 8 | 3 | 0.849 s | 0.883 s | 0.922 s "
                      "| 0.110 s |", text)
        data = table.as_dict()
        self.assertEqual(data["rows"][0]["operation"], "checkpoint")
        self.assertIsNone(data["rows"][0]["per_branch_mean_s"])


class QuickstartAsyncPostgresTest(unittest.TestCase):
    def test_fake_run_keeps_winner_and_cleans_up(self):
        quick = load("quickstart_async_postgres")
        from virtax import aconnect
        from virtax.testing import AsyncFakeTransport, InMemoryControl

        async def go():
            client = aconnect(
                transport=AsyncFakeTransport(InMemoryControl()))
            try:
                return await quick.run(client)
            finally:
                await client.close()

        summary = asyncio.run(go())
        self.assertTrue(summary["winner"])
        self.assertEqual(summary["remaining"], [summary["winner"]])

    def test_postgres_shape_is_socket_only_egress_off(self):
        quick = load("quickstart_async_postgres")
        self.assertIn("listen_addresses=", quick.PG_ARGS)
        self.assertIn("unix_socket_directories=/tmp", quick.PG_ARGS)
        source = (ROOT / "examples"
                  / "quickstart_async_postgres.py").read_text()
        self.assertIn('egress="off"', source)
        self.assertIn("NOT a virtax cluster", source)


class JudgePacketDocTest(unittest.TestCase):
    def test_packet_labels_gaps_and_links(self):
        text = (ROOT / "docs" / "JUDGE_PACKET.md").read_text()
        for needle in ("No single all-legs runner run is claimed",
                       "external traction is 0",
                       "No rival numbers are quoted",
                       "examples/benchmark_table.py",
                       "examples/quickstart_async_postgres.py",
                       "positive_control: true",
                       "Fork a running agent, isolate its egress",
                       "not any unrelated product",
                       "Feature status audit",
                       "Egress containment evidence surface",
                       "examples/clean_clone_check.py"):
            self.assertIn(needle, text)
        readme = (ROOT / "README.md").read_text()
        self.assertIn("docs/JUDGE_PACKET.md", readme)
        self.assertIn("fork a running agent, isolate its egress", readme)
        self.assertIn("not any unrelated product", readme)
        self.assertIn("Feature status audit", readme)
        self.assertIn("Egress containment evidence", readme)
        self.assertTrue((ROOT / "examples" / "clean_clone_check.py").exists())
        # External-feedback fixes: separate paths, version, deps, errors.
        for needle in ("pick ONE path", "Python 3.10+",
                       "no pip install needed",
                       "no grpcio/protobuf",
                       "offline smoke only, not live-cluster proof"):
            self.assertIn(needle, readme)
        script = (ROOT / "examples" / "clean_clone_check.py").read_text()
        self.assertIn("proc.stdout", script)
        self.assertIn("proc.stderr", script)
        self.assertIn("exit={proc.returncode}", script)


if __name__ == "__main__":
    unittest.main()
