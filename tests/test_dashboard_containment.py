import json, threading, unittest, urllib.request, urllib.error
import sys; sys.path.insert(0,"src")
from branchbox import Branchbox
from branchbox.server import make_server, prometheus, dashboard_html
from virtax import connect
from virtax.testing import InMemoryControl

def make_box():
    c=InMemoryControl(); box=Branchbox(connect(transport=c))
    sb=box.sandbox("python:3.12-slim"); pt=box.checkpoint(sb)
    return c,box,box.fork(pt,2)

class T(unittest.TestCase):
    def test_isolated_networks_by_default(self):
        c,box,br=make_box()
        nets=[m for m in c.machines.values()]
        # sandbox + 2 branches each own network
        self.assertEqual(len(c.networks),3)
    def test_shared_opt_in(self):
        c=InMemoryControl(); box=Branchbox(connect(transport=c))
        sb=box.sandbox("python:3.12-slim",isolate=False); pt=box.checkpoint(sb)
        box.fork(pt,2,isolate=False); self.assertEqual(len(c.networks),1)
    def test_dashboard_api_metrics(self):
        c,box,br=make_box(); box.run(br[0],["true"])
        srv=make_server(box,port=0); t=threading.Thread(target=srv.serve_forever,daemon=True); t.start()
        base=f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            self.assertIn("Branchbox",urllib.request.urlopen(base+"/").read().decode())
            data=json.load(urllib.request.urlopen(base+"/api/branches"))
            self.assertEqual(data["branch_count"],2)
            self.assertIn("branchbox_execs_total",urllib.request.urlopen(base+"/metrics").read().decode())
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(urllib.request.Request(base+"/api/branches",method="POST"))
            self.assertEqual(e.exception.code,405)
        finally: srv.shutdown(); srv.server_close()
    def test_non_loopback_requires_token(self):
        c,box,br=make_box()
        with self.assertRaises(ValueError): make_server(box,host="0.0.0.0")
        srv=make_server(box,host="127.0.0.1",port=0,token="x"*20); srv.server_close()
    def test_attestation_malformed(self):
        self.assertFalse(Branchbox.verify_attestation(None))
        self.assertFalse(Branchbox.verify_attestation({"timeline":"x"}))
        self.assertFalse(Branchbox.verify_attestation({"timeline":[1]}))
if __name__=="__main__": unittest.main()
