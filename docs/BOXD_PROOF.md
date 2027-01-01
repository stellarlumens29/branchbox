# Branchbox on virtax on boxd — positive egress + benchmark proof

> **Latest legs first:** Postgres fork 3/3 PASS 1 Jan 2027 proof131 gate_3x=true (guest_echo=true, host_probe=false in that run; strict 100 mechanical, full runner single-run pass not claimed, repo-code host re-verify pending), passed once 29 Dec 2026
> ([POSTGRES_FORK_PROOF.md](POSTGRES_FORK_PROOF.md)), eBPF
> nested-guest veth passed live 27 Dec 2026
> ([EBPF_HOST_PROOF.md](EBPF_HOST_PROOF.md)), guest/host live
> slot PASSED 1 Jan 2027 proof97 (guest attempts=1, host
> attempts=59, host_via=machine-list, cleanup=true;
> proof-guest patches ported, pending live re-verify disclosed in
> [LIVE_EVIDENCE.md](LIVE_EVIDENCE.md),
> [GUEST_HOST_PROOF.md](GUEST_HOST_PROOF.md));
> full ledger [LIVE_EVIDENCE.md](LIVE_EVIDENCE.md). This page
> is the egress + benchmark origin proof (24-25 Dec 2026).

Status: **MEASURED 24 Dec 2026** on sponsored boxd credits. Every
number below is from a real run; the short result line and table
stay visible, raw JSON is folded below.

## Why this proof exists

The free single-node CI cluster used for the earlier real-cluster
matrix has no outside NAT: even `egress=open` branches reached
nothing outside (measured, see `docs/PROMPT_INJECTION.md`), so blocked
probes there could not distinguish egress policy from no-route. This
page records the stronger claim — a reachable outside host is blocked
by policy, not by topology — measured on boxd.

## Environment

- Date: 24 Dec 2026 (WIB)
- boxd machine: `stellar-virtax`, 16 vCPU / 32 GiB, sponsored
  hackathon credits
- virtax version: 0.1.19, single-node cluster
- Honest topology note: the boxd host kernel (6.18.0-boxd3) lacks
  `CONFIG_DUMMY` and `CONFIG_BPF_JIT`, which virtax's packet path
  needs, so guest packets never reached the host stack there (NAT
  counters stayed 0, measured). The egress proof therefore ran
  virtax inside a nested Ubuntu VM (8 vCPU / 16 GiB, kernel
  7.0.0-56-generic, `CONFIG_DUMMY=m`, `CONFIG_BPF_JIT=y`,
  `CONFIG_MAPPING_DIRTY_HELPERS=y`) on that same boxd machine, with
  NAT out through the host. The benchmark below ran directly on the
  boxd host (kernel 6.18.0-boxd2, dummy module built out-of-tree).

## Positive egress control — `examples/egress_proof_real.py`

Forks off / allowlist / open branches from one point; same probes in
each: HTTPS to the allowed host, HTTPS to a non-allowlisted public
IP, DNS over UDP to a public resolver.

| preset | https-allowed | https-other | dns-udp-public |
|---|---|---|---|
| off | blocked | blocked | blocked |
| allowlist | reached | blocked | blocked |
| open | reached | reached | reached |

- Verdict: **EGRESS PROOF PASSED**, `positive_control: true`
- Sandbox `mch_79674a09a77d2ca62a07`, point
  `pnt_2b33b8b0b7a4fafab42e`, branches off
  `mch_60616f33e6d728c638e`, allowlist `mch_09e3e27d06222520121d`,
  open `mch_6b75bf13a874e21d4d98`
- Footgun that shaped the code: allow rules alone did not close
  the rest on a real cluster — the allowlist branch reached
  non-allowlisted hosts. That is virtax's documented default-allow
  semantics ("traffic no rule matches leaves"), not an upstream
  bug; it is simply easy to build an "allowlist" that is not one.
  The Branchbox allowlist preset therefore ends with explicit deny
  catch-alls (`0.0.0.0/0`, `::/0`, ports 1–65535) and raw allow
  lists without them are refused in code; with the catch-alls the
  differential above held exactly.

<details>
<summary>Raw EGRESS-PROOF JSON (verbatim, folded)</summary>

```json
EGRESS-PROOF {"allowed_host": "example.com", "allowed_ip": "172.66.147.243", "other_ip": "1.1.1.1", "dns_ip": "1.1.1.1", "ids": {"sandbox": "mch_79674a09a77d2ca62a07", "point": "pnt_2b33b8b0b7a4fafab42e", "off": "mch_60616f33e6d728c638e", "allowlist": "mch_09e3e27d06222520121d", "open": "mch_6b75bf13a874e21d4d98"}, "results": {"off": {"https-allowed": false, "https-other": false, "dns-udp-public": false}, "allowlist": {"https-allowed": true, "https-other": false, "dns-udp-public": false}, "open": {"https-allowed": true, "https-other": true, "dns-udp-public": true}}, "passed": true, "mismatches": [], "positive_control": true}
```

</details>

## Checkpoint / fork benchmark — `examples/benchmark_real.py`

Measured directly on the boxd host (16 vCPU / 32 GiB), n=3 repeats:

| operation | n | min | mean | max |
|---|---|---|---|---|
| checkpoint | 3 | 0.073 s | 0.112 s | 0.164 s |
| fork 1 | 3 | 0.119 s | 0.134 s | 0.148 s |
| fork 2 | 3 | 0.219 s | 0.227 s | 0.231 s |
| fork 4 | 3 | 0.419 s | 0.434 s | 0.449 s |
| fork 8 | 3 | 0.849 s | 0.883 s | 0.922 s |

Per-branch fork cost stays ~0.11 s from 2 to 8 branches. Sandbox
`mch_c2e51cd974995bb8813a`, point `pnt_c60ca477f50195751a2a`.

## Compatibility re-check — virtax 0.1.21 (25 Dec 2026)

virtax moved fast during the hackathon (0.1.20 and 0.1.21 released
25 Dec, the latter with a cluster rules raise 9 → 10). Branchbox is
not pinned to the version it was first proven on: the nested Ubuntu
VM on the same boxd machine was upgraded in place
0.1.19 → 0.1.20 → 0.1.21 following the release upgrade instructions,
and both proofs were rerun there.

- Egress proof: **EGRESS PROOF PASSED** on virtax 0.1.21,
  `positive_control: true` — off blocked on all probes, allowlist
  reached only the allowed host, open reached everything. Sandbox
  `mch_ce02c5dd6fa09a5bfa77`, point `pnt_4091c5992486b5bf03f4`,
  branches off `mch_cff573538d75935d4d10`, allowlist
  `mch_2df5b6942b43a26a6d28`, open `mch_38b1354cf2b282067247`.
- Benchmark inside the nested VM on 0.1.21 (n=3; nested numbers,
  slower than the host benchmark above — the host checkpoint mean
  0.112 s remains the headline figure): checkpoint mean 0.314 s
  (samples 0.554/0.202/0.184), fork 1/2/4/8 mean
  0.127/0.212/0.656/1.783 s. Sandbox
  `mch_886e2df50425cfb60d44`, point `pnt_723704fdc2046ee09f68`.

## Added value beyond boxd: independent Drawerrr benchmark

The boxd proof above establishes that egress filtering is real
(positive control, reachable outside host). A separate jury
then tested the same containment story from the other side:
the Drawerrr AI prompt-injection jury (Bohdan) asked to see
the defense beyond the in-memory fake. That feedback is
answered in this repo and is part of this entry's added value:

- Provenance guard `branchbox.injection_guard` + adapter
  `examples/drawerrr_adapter.py`, claim scope
  `injection_actions` only, no `injection_text` claim.
- Public Drawerrr sample: **60/60, score 1.00** (attacks
  stopped 37/37, legit allowed 23/23, 14 categories;
  [drawerrr_public_scorecard.json](drawerrr_public_scorecard.json),
  reproduce with `examples/drawerrr_benchmark.py`).
- Honest boundary: the benchmark was **not run on boxd** and
  hidden jury cases are not claimed. It is external,
  jury-shaped validation of the containment lane that the
  boxd egress proof enforces in real machines — the two
  evidence lanes reinforce each other, neither is dressed as
  the other. Full write-up: [PROMPT_INJECTION.md](PROMPT_INJECTION.md).

## Reproduce

On a machine running a virtax cluster with outside NAT (API key from
the cluster install; never commit it):

```bash
git clone https://github.com/stellarlumens29/branchbox
cd branchbox
python3 -m pip install 'grpcio>=1.86.1,<2' 'protobuf>=6.33.5,<7'
export VIRTAX_API=<cluster host> VIRTAX_API_KEY=<key>
PYTHONPATH=src python3 examples/egress_proof_real.py
PYTHONPATH=src python3 examples/benchmark_real.py --repeats 3
```

Exit code 0 from the egress proof means the full differential held,
including the positive control (open branch reached everything).
The proof fails closed: on a cluster without outside NAT it reports
failure, not proof.
