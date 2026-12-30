# Traction drafts — ready, not posted

Status: drafts only. Nothing here has been posted, submitted, or
published; each surface needs its own explicit owner approval
before use. Numbers below are the measured ones from README /
docs/BOXD_PROOF.md; pending live proofs are labelled pending in
every draft. Update the test count and pending labels at post
time if a live run has landed since.

## X post (owner POV)

i built branchbox for the virtax holiday hackathon

one virtax point primitive, three governed lanes

agent branches with per branch egress, postgres branches, and a warm ingress pool under one review and attestation layer

177 of 177 python sdk methods sync and async

egress proven on a real cluster with a positive control

checkpoint mean 0.112 seconds

prompt injection harness 16 of 16 contained

pip install branchbox

demo and code in the replies

Honesty check before posting: Postgres fork passed live once
29 Dec 2026 (not 3x consecutive) and eBPF nested-guest veth
passed twice 27 Dec (current source sha needs a fresh run);
guest/host live slot + host probe remain pending — never post
those as proven until their short result lines exit 0. Reply 1: demo
https://www.youtube.com/watch?v=b_7iJc8HPN8 Reply 2: repo
https://github.com/stellarlumens29/branchbox and PyPI
https://pypi.org/project/branchbox/

## Discord update (#virtax-hackathon)

Branchbox update: the entry is now one virtax point primitive
across three governed lanes — agent branches, Postgres
branches, warm ingress pool — under one egress/review/
attestation layer. Measured so far: 177/177 Python SDK methods
(sync + async), egress positive control on a real cluster
(0.1.19, re-verified 0.1.21), checkpoint mean 0.112s,
prompt-injection harness 16/16 contained, `pip install
branchbox` live. Postgres fork passed live once 29 Dec (not 3x), eBPF
nested-guest veth passed twice 27 Dec (current sha fresh run
pending); guest/host live slot + host probe pending, labelled
in the repo. Drawerrr public injection_actions 60/60. Demo:
https://www.youtube.com/watch?v=b_7iJc8HPN8 Code:
https://github.com/stellarlumens29/branchbox

## GitHub release notes draft (next tag)

Branchbox — forkable AI sandboxes on virtax points.

- Python SDK: 177/177 methods sync + async, 155/155 control
  RPCs in the in-memory fake.
- Containment: per-branch egress (off/allowlist/open, deny
  catch-alls appended, raw allow-only refused), transactional
  checkpoint/commit/rewind, hash-chained attestation, human
  review gate, prompt-injection harness 16/16 contained.
- Systems lanes: warm-pool autoscaler, hitless ingress drain +
  canary rollback, Postgres branch plan + fail-closed evidence,
  eBPF default-deny TC compiler + static verifier.
- Live proof: Postgres fork passed once 29 Dec (not 3x),
  eBPF nested-guest veth passed twice 27 Dec (current sha
  fresh run pending); guest/host slot + host probe pending.
- Install: `pip install branchbox`. Demo:
  https://www.youtube.com/watch?v=b_7iJc8HPN8

## Pre-post checklist

1. Re-read README proof table; every number in the draft still
   matches a measured source.
2. Pending labels still accurate (no live run landed since, or
   update the draft with its short result line).
3. Owner approval for the exact surface and exact text.
4. Post, then verify the live link and record it; never report
   posted from a draft alone.
