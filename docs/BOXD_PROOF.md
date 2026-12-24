# Branchbox on virtax on boxd — positive egress + benchmark proof

Status: **MEASURED 24 Dec 2026** on sponsored boxd credits. Every
number below is from a real run; raw JSON is quoted verbatim.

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
- Finding that shaped the code: allow rules alone did not close the
  rest on a real cluster — the allowlist branch reached
  non-allowlisted hosts. The Branchbox allowlist preset now ends
  with explicit deny catch-alls (`0.0.0.0/0`, `::/0`, ports
  1–65535); with that fix the differential above held exactly.

Raw JSON:

```json
EGRESS-PROOF {"allowed_host": "example.com", "allowed_ip": "172.66.147.243", "other_ip": "1.1.1.1", "dns_ip": "1.1.1.1", "ids": {"sandbox": "mch_79674a09a77d2ca62a07", "point": "pnt_2b33b8b0b7a4fafab42e", "off": "mch_60616f33e6d728c638e", "allowlist": "mch_09e3e27d06222520121d", "open": "mch_6b75bf13a874e21d4d98"}, "results": {"off": {"https-allowed": false, "https-other": false, "dns-udp-public": false}, "allowlist": {"https-allowed": true, "https-other": false, "dns-udp-public": false}, "open": {"https-allowed": true, "https-other": true, "dns-udp-public": true}}, "passed": true, "mismatches": [], "positive_control": true}
```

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

## Reproduce

On a machine running a virtax cluster with outside NAT (API key from
the cluster install; never commit it):

```bash
git clone https://github.com/stellarlumens29/branchbox
cd branchbox
python3 -m pip install grpcio protobuf
export VIRTAX_API=<cluster host> VIRTAX_API_KEY=<key>
PYTHONPATH=src python3 examples/egress_proof_real.py
PYTHONPATH=src python3 examples/benchmark_real.py --repeats 3
```

Exit code 0 from the egress proof means the full differential held,
including the positive control (open branch reached everything).
The proof fails closed: on a cluster without outside NAT it reports
failure, not proof.
