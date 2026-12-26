import importlib.util, pathlib, unittest
spec = importlib.util.spec_from_file_location(
    "bug_hunt_real", pathlib.Path(__file__).parents[1] / "examples" / "bug_hunt_real.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

class Classify(unittest.TestCase):
    def base(self):
        return {c: False for c in mod.CASES[:-1]} | {"open-control": True}
    def test_clean(self):
        self.assertTrue(mod.classify(self.base())["clean"])
    def test_gateway_dns_violation(self):
        o = self.base(); o["gateway-dns-off"] = True
        v = mod.classify(o)
        self.assertEqual(v["violations"], ["gateway-dns-off"]); self.assertFalse(v["clean"])
    def test_fork_inheritance_violation(self):
        o = self.base(); o["fork-no-egress"] = True
        self.assertIn("fork-no-egress", mod.classify(o)["violations"])
    def test_no_positive_control_inconclusive(self):
        o = self.base(); o["open-control"] = False
        v = mod.classify(o)
        self.assertFalse(v["clean"]); self.assertIn("open-control", v["inconclusive"])
    def test_missing_probe_inconclusive_not_clean(self):
        o = self.base(); del o["ipv6-off"]
        self.assertFalse(mod.classify(o)["clean"])
    def test_probe_script_covers_channels(self):
        s = mod._probe_script(5.0)
        for token in ("10.64.0.1", "dns-tcp", "ipv6", "gateway-dns"):
            self.assertIn(token, s)
if __name__ == "__main__":
    unittest.main()
