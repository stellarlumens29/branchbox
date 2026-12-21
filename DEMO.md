# Branchbox demo storyboard (<= 3 minutes, real cluster)

Status: **script only — this has NOT been run on a real virtax cluster yet.**
Every "expected output" line below is predicted from the fake-verified code
path and the documented virtax behaviour (machine from OCI image first
command ~0.69s, from a point ~0.09s, per upstream README measurements).
IDs, timings and phases must be re-checked on the real cluster and this
file updated with the recorded values before the video is shot. The fake
run (`branchbox --fake demo`) is labelled FAKE on screen and must never be
presented as cluster footage.

## Preflight (before recording, not in the video)

```sh
# 1. cluster up, one server is enough (docs: try virtax on one server)
vx node list                      # expect control/worker/ingress alive
# 2. descriptor set generated from the virtax protos
python scripts/generate_protos.py --virtax ~/path/to/virtax-checkout
# 3. env, same names vx reads
export VIRTAX_API=<cluster api address or https name>
export VIRTAX_API_KEY=<operator key>   # never show this on screen
# 4. warm the image so the demo is not a registry pull
vx disk from-image docker.io/library/python:3.12-slim --name warm
pip install -e .                  # provides the `branchbox` command
```

Recording: terminal only, font >= 16pt, window maximised, no API key or
state-file secrets visible. Target 2:30, hard limit 3:00.

## Storyboard

### 0:00–0:20 — the problem, one command
Narration: "An AI agent is about to run a risky change. Branchbox
checkpoints the sandbox on a virtax point — memory and disk — then forks
that instant into parallel attempts."
```sh
branchbox branch --state demo-state.json --branches 3 --ttl 900
```
Expected output (IDs will differ):
```
REAL CLUSTER MODE: talking to VIRTAX_API
sandbox mch_… point pnt_…
branch branch-0 mch_… egress=off
branch branch-1 mch_… egress=off
branch branch-2 mch_… egress=off
state saved to demo-state.json
```
Point at: three machines, one point, egress off by default.

### 0:20–1:00 — run a different attempt in each branch
```sh
branchbox run --state demo-state.json --branch branch-0 -- python3 -c "open('/tmp/branchbox-demo/attempt.txt','w').write('fix A\n'); print('attempt A done')"
branchbox run --state demo-state.json --branch branch-1 -- python3 -c "open('/tmp/branchbox-demo/attempt.txt','w').write('fix B\n'); print('attempt B done')"
branchbox run --state demo-state.json --branch branch-2 -- python3 -c "print('attempt C done')"
```
Expected: each line `run branch-N code=0 out='attempt X done'`.
If time is tight, run all three at once instead:
`branchbox run --state demo-state.json -- python3 -V`

### 1:00–1:40 — diff the branches, meter them
Narration: "Same starting instant, different filesystems. The diff is
content hashes over machine.fs, not timestamps."
```sh
branchbox diff --state demo-state.json branch-0 branch-1
branchbox meter --state demo-state.json
```
Expected diff summary: `diff branch-0 -> branch-1 under
/tmp/branchbox-demo: +0 -0 ~1 =1` with `changed:
["/tmp/branchbox-demo/attempt.txt"]`, task.txt unchanged.
Expected meter: `execs` 3 total, per-branch wall_seconds and bytes,
`note: local metering only, not cluster billing` — say that out loud,
judges read code.

### 1:40–2:10 — keep the winner, prove the losers are gone
```sh
branchbox keep --state demo-state.json branch-0
vx machine list
```
Expected: `winner branch-0 kept; remaining=['branch-0']`, and the vx list
shows the sandbox plus branch-0 only (branch-1/branch-2 machines and their
boot disks removed).

### 2:10–2:40 — the Python API in one screen
```sh
python examples/branchbox_demo.py --real
```
Expected: sandbox + checkpoint lines, three branches with egress
off/allowlist/open, run results, one changed file in the diff, meter
summary, winner kept, rollback machine running. Narrate the rollback line:
"rollback is just starting again from the same point."
Cut this segment first if the earlier commands ran long; the CLI story
alone is a complete demo.

### 2:40–3:00 — close
One sentence, no pitch deck: "Branchbox is a Python SDK for virtax plus
forkable sandboxes on points; repo and README show how to run it."
End on the terminal, not a slide.

## Fallbacks while recording

- Image pull slow: preflight warm step already pulled it; if still slow,
  cut to the fork lines in editing and say the image was pre-pulled.
- A branch fails to start: re-run `branchbox branch` with a fresh state
  file; do not debug on camera.
- Diff shows extra changed files (interpreter caches under the root):
  narrow with `--root /tmp/branchbox-demo` (already the default) and
  re-shoot that segment.
- Anything over 3:00: drop the 2:10 API segment, keep CLI + close.

## Honesty checklist before hand-in

- [ ] Demo recorded against a real cluster, banner reads REAL CLUSTER MODE
- [ ] Expected outputs above replaced with the recorded ones
- [ ] No API key, operator key or state-file secret visible in any frame
- [ ] Video <= 3:00, repo public, README says what was built in the window
