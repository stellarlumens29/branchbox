import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from branchbox import AsyncBranchbox, Branchbox
from virtax import aconnect, connect
from virtax.testing import AsyncFakeTransport, InMemoryControl


class BranchboxTest(unittest.TestCase):
    def test_fork_run_keep_winner(self):
        def handler(machine_id, command, stdin):
            return 0, f"ran {' '.join(command)} on {machine_id}\n".encode(), b""
        client = connect(transport=InMemoryControl(exec_handler=handler))
        box = Branchbox(client)
        sandbox = box.sandbox("docker.io/library/python:3.12-slim",
                              command=["sleep", "infinity"])
        point = box.checkpoint(sandbox)
        branches = box.fork(point, 3)
        self.assertEqual(len({b.machine.id for b in branches}), 3)
        results = box.run_all(branches, [["fix-a"], ["fix-b"], ["fix-c"]])
        self.assertTrue(all(r.code == 0 for r in results))
        meter = box.meter()
        self.assertEqual(sum(m["execs"] for m in meter.values()), 3)
        box.keep_winner(branches[1])
        self.assertEqual(list(box.branches), ["branch-1"])
        rolled = box.rollback(point, name="retry")
        self.assertEqual(rolled.machine.phase, "running")


class AsyncTest(unittest.IsolatedAsyncioTestCase):
    async def test_async_core_flow(self):
        client = aconnect(transport=AsyncFakeTransport(InMemoryControl()))
        network = await client.network.create(name="async-net")
        image = await client.image.oci("docker.io/library/alpine:3.20")
        machine = await client.machine.create(
            from_=image, devices=[client.machine.net(network, egress=False)],
            wait=True, timeout=5)
        self.assertEqual(machine.phase, "running")
        result = await client.machine.exec(machine, ["echo", "async"])
        self.assertEqual(result.text, "echo async\n")
        await client.machine.fs.write(machine, "/a.txt", "data")
        self.assertEqual(await client.machine.fs.read(machine, "/a.txt"),
                         b"data")
        point = await client.machine.capture(machine, wait=True)
        clone = await client.machine.create(
            from_=await client.image.point(point), wait=True, timeout=5)
        self.assertNotEqual(clone.id, machine.id)
        await client.close()

    async def test_async_review_gate(self):
        client = aconnect(transport=AsyncFakeTransport(InMemoryControl()))
        box = AsyncBranchbox(client)
        sandbox = await box.sandbox("docker.io/library/alpine:3.20")
        fs = client.machine.fs
        await fs.mkdir(sandbox, "/workspace")
        await fs.write(sandbox, "/workspace/task.txt", b"task\n")
        clean, attempt = await box.fork(await box.checkpoint(sandbox), 2)
        await fs.write(attempt.machine, "/workspace/result.txt", b"done\n")
        review = await box.review(clean, attempt)
        kept = await box.keep_approved(attempt, review,
                                       approved_by="stellar")
        self.assertIs(kept, attempt)
        await client.close()


if __name__ == "__main__":
    unittest.main()
