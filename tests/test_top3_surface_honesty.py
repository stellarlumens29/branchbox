import pathlib, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
def read(p): return (ROOT/p).read_text()
class Top3SurfaceHonesty(unittest.TestCase):
    def test_proof_honesty_not_stale_pending(self):
        for p in ("examples/systems_proof.py","examples/policy_proof.py","docs/TRACTION_DRAFT.md"):
            s=read(p)
            self.assertNotIn("Postgres fork pending",s,p)
            self.assertNotIn("live PG fork, eBPF host loading, guest/host slot pending",s,p)
            self.assertIn("passed once",s,p)
    def test_dossier_latest_integration_blueprint(self):
        s=read("docs/DOSSIER.md")
        for k in ("0.1.27","0.1.25 -> 0.1.26 -> 0.1.27","claude_blueprint_diag","go=false","158 public","gate_90=false"):
            self.assertIn(k,s)
    def test_no_top3_or_traction_inflation(self):
        s=read("docs/DOSSIER.md")+read("docs/POSITIONING.md")
        self.assertIn("traction not claimed",s)
        self.assertNotIn("top 3 guaranteed",s.lower())
if __name__=="__main__": unittest.main()
