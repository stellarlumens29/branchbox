import importlib.util
import pathlib
import unittest

PATH = pathlib.Path(__file__).parent.parent / "examples" / \
    "guest_host_live_slot.py"
spec = importlib.util.spec_from_file_location("guest_host_live_slot", PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class GuestHostProofTest(unittest.TestCase):
    def test_echo_exact(self):
        self.assertEqual(mod.echo_handler(mod.PING), mod.PONG)

    def test_contract_records(self):
        c = mod.EchoContract()
        c.init(config={"proof": True}, machine="mch_x", why="started")
        c.hook(moment="before-capture")
        self.assertEqual(len(c.events), 2)

    def test_names(self):
        self.assertEqual(mod.GUEST_NAME, "branchbox-echo")
        self.assertEqual(mod.HOST_NAME, "branchbox-whois")


if __name__ == "__main__":
    unittest.main()
