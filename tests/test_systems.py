import unittest
from branchbox.systems import WarmPool, IngressRouter, PostgresBranchPlan, compile_ebpf_egress, systems_proof
class T(unittest.TestCase):
    def test_pool_scales_on_queue_and_slo(self):
        p=WarmPool(); self.assertEqual(p.plan(0,100)["fork"],2); self.assertTrue(p.plan(3,900)["slo_breach"])
    def test_pool_acquire_release(self):
        p=WarmPool(); p.warm=["b1"]; self.assertEqual(p.acquire(),"b1"); self.assertEqual(p.release("b1"),"warm")
    def test_drain_hitless(self):
        r=IngressRouter(); r.add("a"); r.route("k"); r.drain("a")
        self.assertIsNone(r.route("k2")); self.assertEqual(r.complete("a"),"drained")
    def test_canary_rollback(self):
        r=IngressRouter(); r.add("c"); self.assertEqual(r.canary("c",10,0.5)["action"],"rollback")
    def test_pg_plan(self):
        p=PostgresBranchPlan("prod","feat","pnt_1"); self.assertEqual(p.validate(),[])
        self.assertIn("sslmode=require",p.connection_string("db.internal"))
    def test_pg_refuses_no_point(self):
        self.assertTrue(PostgresBranchPlan("a","b","").validate())
    def test_ebpf_default_deny_and_refuses_catchall(self):
        self.assertIn("default deny",compile_ebpf_egress([("10.0.0.0/8",443)]))
        with self.assertRaises(ValueError): compile_ebpf_egress([("0.0.0.0/0",443)])
    def test_proof(self): self.assertTrue(systems_proof()["ebpf_default_deny"])
if __name__=="__main__": unittest.main()
