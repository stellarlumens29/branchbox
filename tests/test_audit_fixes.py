import hashlib,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from branchbox import Branchbox, normalize_egress
from virtax import connect
from virtax.testing import InMemoryControl
from virtax.models import Point

def make():
 c=InMemoryControl(); b=Branchbox(connect(transport=c)); s=b.sandbox("docker.io/library/alpine:3.20",command=["sleep","infinity"]); return c,b,s
class AuditFixes(unittest.TestCase):
 def test_canonical_and_split_egress_rejected(self):
  for rules in ([{"action":"Allow","to":"0.0.0.0/0"}],[{"action":"ACTION_ALLOW","to":"::/0"}],[{"action":"allow","to":"0.0.0.0/1","ports":[{"from":1,"to":65535}]},{"action":"allow","to":"128.0.0.0/1","ports":[{"from":1,"to":65535}]}]):
   with self.assertRaises(ValueError): normalize_egress(rules)
  with self.assertRaises(ValueError): normalize_egress("allowlist",allow=["0.0.0.0/1","128.0.0.0/1"])
  with self.assertRaises(ValueError): normalize_egress([{"action":"DENY","to":"10.0.0.1/8","protocol":"PROTOCOL_TCP"}])
  self.assertEqual(normalize_egress([{"action":"DENY","to":"10.0.0.0/8","protocol":"PROTOCOL_TCP"}])[1][0],{"action":"deny","to":"10.0.0.0/8","ports":[{"from":1,"to":65535}],"protocol":"tcp"})
 def test_fork_verified_marker_and_discard_guard(self):
  c,b,s=make(); b.client.machine.fs.mkdir(s,"/w"); b.client.machine.fs.write(s,"/w/a",b"x"*2000000)
  br=b.fork(b.checkpoint(s),1)[0]; self.assertTrue(br.verified); self.assertTrue(br.marker_sha256)
  snap=b.snapshot(br,"/w",max_file_bytes=10); self.assertEqual(snap["/w/a"].sha256,hashlib.sha256(b"x"*2000000).hexdigest()); self.assertFalse(snap["/w/a"].truncated)
  br.verified=False
  with self.assertRaises(RuntimeError): b.discard(br)
  with self.assertRaises(RuntimeError): b.keep_winner(br)
  self.assertTrue(b.discard(br,force=True))
 def test_snapshot_bounds(self):
  c,b,s=make(); b.client.machine.fs.mkdir(s,"/w"); b.client.machine.fs.write(s,"/w/a",b"12345"); br=b.fork(b.checkpoint(s),1)[0]
  for kw in ({"max_total_bytes":4},{"max_dirs":0},{"max_depth":0}):
   # max_depth root=0 allowed, use nested check separately below
   if "max_depth" in kw: continue
   with self.assertRaises(ValueError): b.snapshot(br,"/w",**kw)
 def test_data_disk_guard(self):
  c,b,s=make(); p=b.checkpoint(s); p.disks["data"]="dsk_x"
  with self.assertRaises(ValueError): b.fork(p,1)
class SnapshotStubTest(unittest.TestCase):
 def test_symlink_not_followed_and_depth_bound(self):
  c,b,s=make(); br=b.fork(b.checkpoint(s),1)[0]
  from virtax.models import FsEntry
  entries={"/w":[FsEntry("loop","/w/loop","symlink",0,symlink="/w"),FsEntry("d","/w/d","directory")],"/w/d":[FsEntry("x","/w/d/x","file",1)]}
  b.client.machine.fs.list=lambda machine,path: entries[path]
  b.client.machine.fs.read_stream=lambda machine,path: iter([b"x"])
  snap=b.snapshot(br,"/w"); self.assertEqual(snap["/w/loop"].type,"symlink")
  with self.assertRaises(ValueError): b.snapshot(br,"/w",max_depth=0)
 def test_marker_mismatch_rejected(self):
  c,b,s=make(); br=b.fork(b.checkpoint(s),1)[0]
  from branchbox.core import MARKER_PATH
  b.client.machine.fs.write(br.machine,MARKER_PATH,b"tampered")
  with self.assertRaises(RuntimeError): b._verify_branch(br)
