"""proof97 port: slot services at machine create (convert)."""
import sys, unittest
from pathlib import Path
from types import SimpleNamespace
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from virtax.convert import create_machine_request  # noqa: E402

IMG = SimpleNamespace(kind="oci", disk="dsk_1", is_resume=False)

class CreateServicesTests(unittest.TestCase):
    def test_services_at_create_inside(self):
        req = create_machine_request(
            from_=IMG, services=[{"service": "branchbox-echo",
                                  "config": {"proof": True}}])
        inside = req["start"]["oci"]["inside"]
        self.assertEqual(inside["services"],
                         [{"service": "branchbox-echo",
                           "config": '{"proof": true}'}])

    def test_no_services_no_key(self):
        req = create_machine_request(from_=IMG)
        self.assertNotIn("services", req["start"]["oci"]["inside"])

    def test_bad_service_refused(self):
        for bad in ("branchbox-echo", [{"config": {}}],
                    [{"service": "x", "evil": 1}]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                create_machine_request(from_=IMG, services=bad)

    def test_services_refused_on_efi(self):
        efi = SimpleNamespace(kind="efi", disk="dsk_1", is_resume=False)
        with self.assertRaises(Exception):
            create_machine_request(
                from_=efi, services=[{"service": "branchbox-echo"}])

if __name__ == "__main__":
    unittest.main()

class DuplicateServiceTests(unittest.TestCase):
    def test_duplicate_service_refused(self):
        with self.assertRaises(ValueError):
            create_machine_request(from_=IMG, services=[
                {"service": "branchbox-echo"}, {"service": "branchbox-echo"}])
