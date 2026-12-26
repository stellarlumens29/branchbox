"""Transactional shell steps + hash-chained attestation (fake plane)."""
import asyncio, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from branchbox import AsyncBranchbox, Branchbox
from virtax import aconnect, connect
from virtax.testing import AsyncFakeTransport, InMemoryControl

def handler(machine, command, stdin=b""):
    if command and command[0] == "fail":
        return (3, b"boom", b"")
    if command and command[0] == "explode":
        raise RuntimeError("exec blew up")
    return (0, b"ok", b"")

def make():
    control = InMemoryControl(exec_handler=handler)
    box = Branchbox(connect(transport=control))
    sandbox = box.sandbox("docker.io/library/python:3.12-slim", command=["sleep","infinity"])
    branch = box.fork(box.checkpoint(sandbox), 1)[0]
    return control, box, branch

class TransactionalTest(unittest.TestCase):
    def test_commit_keeps_branch_and_timeline(self):
        _, box, branch = make()
        txn = box.run_transactional(branch, ["true"], label="step1")
        self.assertTrue(txn.committed); self.assertFalse(txn.rolled_back)
        self.assertIs(txn.branch, branch)
        self.assertEqual(branch.timeline[-1]["label"], "step1")
    def test_failure_rewinds_replaces_preserves_egress(self):
        control, box, branch = make()
        old_id = branch.machine.id
        txn = box.run_transactional(branch, ["fail"], label="bad")
        self.assertFalse(txn.committed); self.assertTrue(txn.rolled_back)
        self.assertEqual(txn.result.code, 3)
        self.assertNotEqual(txn.branch.machine.id, old_id)
        self.assertNotIn(old_id, control.machines)
        self.assertEqual(txn.branch.egress, "off")
        self.assertEqual(txn.branch.timeline[-1]["rolled_back"], True)
    def test_exception_rewinds_and_reraises(self):
        _, box, branch = make()
        with self.assertRaises(RuntimeError):
            box.run_transactional(branch, ["explode"])
        live = list(box.branches.values())
        self.assertEqual(len(live), 1)
        self.assertTrue(live[0].timeline[-1]["error"])
    def test_attestation_chain_verifies_and_tamper_fails(self):
        _, box, branch = make()
        box.run_transactional(branch, ["true"], label="a")
        txn = box.run_transactional(branch, ["fail"], label="b")
        bundle = box.attestation(txn.branch)
        self.assertTrue(Branchbox.verify_attestation(bundle))
        bundle["timeline"][0]["code"] = 99
        self.assertFalse(Branchbox.verify_attestation(bundle))
    def test_bad_label_and_command_rejected_before_checkpoint(self):
        _, box, branch = make()
        with self.assertRaises(ValueError):
            box.run_transactional(branch, ["true"], label="x"*201)
        with self.assertRaises(ValueError):
            box.run_transactional(branch, "true")
    def test_async_transactional(self):
        async def go():
            control = InMemoryControl(exec_handler=handler)
            box = AsyncBranchbox(aconnect(transport=AsyncFakeTransport(control)))
            sandbox = await box.sandbox("docker.io/library/python:3.12-slim", command=["sleep","infinity"])
            branch = (await box.fork(await box.checkpoint(sandbox), 1))[0]
            txn = await box.run_transactional(branch, ["fail"], label="bad")
            assert txn.rolled_back and txn.result.code == 3
            assert AsyncBranchbox.verify_attestation(box.attestation(txn.branch))
        asyncio.run(go())

if __name__ == "__main__":
    unittest.main()
