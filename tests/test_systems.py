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


class TestSystemsHardening(unittest.TestCase):
    def test_ebpf_ipv6_refused_not_dropped(self):
        with self.assertRaises(ValueError): compile_ebpf_egress([("2606:2800::/32",443)])
    def test_ebpf_dedupes_rules(self):
        src=compile_ebpf_egress([("93.184.216.0/24",443),("93.184.216.0/24",443)])
        self.assertEqual(src.count("TC_ACT_OK;"),1)
    def test_postgres_rejects_injection(self):
        self.assertTrue(PostgresBranchPlan("prod","x;DROP TABLE y","pnt_1").validate())
        with self.assertRaises(ValueError):
            PostgresBranchPlan("prod","feature_x","pnt_1").connection_string("evil/host")
        with self.assertRaises(ValueError):
            PostgresBranchPlan("prod","feature_x","pnt_1").connection_string("db.internal",70000)
    def test_warmpool_release_no_duplicate(self):
        pool=WarmPool(target_warm=2); pool.warm=["a"]; pool.active=["a"]
        pool.release("a"); self.assertEqual(pool.warm,["a"])

class SystemsDepth2(unittest.TestCase):
    def test_ebpf_udp_and_bad_proto(self):
        src=compile_ebpf_egress([("1.1.1.1/32",53,"udp"),("93.184.216.34/32",443)])
        self.assertIn("proto == 17",src); self.assertIn("proto == 6",src)
        with self.assertRaises(ValueError): compile_ebpf_egress([("1.1.1.1/32",53,"icmp")])
    def test_postgres_readiness_fail_closed(self):
        p=PostgresBranchPlan("prod","feat","pnt_1")
        self.assertTrue(p.readiness("host:5432 - accepting connections",True)["ready"])
        self.assertFalse(p.readiness("accepting connections",False)["ready"])
        self.assertFalse(p.readiness("no response",True)["ready"])
        self.assertTrue(PostgresBranchPlan.valid_lsn("0/16B3748"))
        self.assertFalse(PostgresBranchPlan.valid_lsn("0/16B3748;DROP"))

class SystemsMax(unittest.TestCase):
    def test_ebpf_source_actually_compilable_shape(self):
        from branchbox.systems import verify_ebpf_source, ebpf_loader_plan
        src=compile_ebpf_egress([("1.1.1.1/32",53,"udp")])
        self.assertTrue(verify_ebpf_source(src)["passed"])
        self.assertIn("__u8 proto",src); self.assertNotIn("bpf/bpf_endian.h",src); self.assertIn("__builtin_bswap16",src)
        self.assertTrue(ebpf_loader_plan("eth0"))
        with self.assertRaises(ValueError): ebpf_loader_plan("eth0;id")
    def test_postgres_evidence_all_legs_required(self):
        p=PostgresBranchPlan("prod","feature_x","pnt_1")
        ok=p.evidence(pg_isready_out="host:5432 - accepting connections",wal_replayed=True,lsn="0/16B3748",select_one=True)
        self.assertTrue(ok["passed"] and ok["connection_published"])
        bad=p.evidence(pg_isready_out="host:5432 - accepting connections",wal_replayed=True,lsn="bad",select_one=True)
        self.assertFalse(bad["passed"] or bad["connection_published"])
    def test_controllers_reject_nan_and_unknown(self):
        with self.assertRaises(ValueError): WarmPool(slo_p95_ms=float("nan"))
        with self.assertRaises(ValueError): WarmPool().plan(1,float("inf"))
        r=IngressRouter(); r.add("a")
        with self.assertRaises(ValueError): r.add("a")
        with self.assertRaises(ValueError): r.complete("missing")
        with self.assertRaises(ValueError): r.canary("a",10,float("nan"))
        self.assertEqual(WarmPool().release(object()),"unknown")
    def test_systems_proof_postgres_valid(self):
        proof=systems_proof(); self.assertTrue(proof["postgres_valid"])
        self.assertTrue(proof["postgres_evidence_passed"] and proof["ebpf_source_verified"])

class EbpfLoaderPlanTcTypeTests(unittest.TestCase):
    def test_add_and_del_name_bpf_type(self):
        from branchbox.systems import ebpf_loader_plan
        plan = ebpf_loader_plan("eth0")
        self.assertIn(
            "tc filter add dev eth0 egress pref 49151 "
            "handle 0xbb01 bpf da obj branchbox_egress.o sec tc",
            plan)
        self.assertIn(
            "tc filter del dev eth0 egress pref 49151 "
            "handle 0xbb01 bpf", plan)
