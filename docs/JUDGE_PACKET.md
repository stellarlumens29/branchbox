# Judge packet — technical deep dive

Fork a running agent, isolate its egress, keep only the approved result. This Branchbox is the virtax hackathon project in this repository — not any unrelated product or project that shares the name.

One page for a technology-weighted review. Every number below is
already captured in this repository; gaps are labelled, not hidden.
No rival numbers are quoted.

## Architecture in one pass

```text
Python app
  -> branchbox (checkpoint / fork / run / review / keep / rollback)
  -> virtax Python SDK (sync + async, 177/177 namespace methods)
  -> virtax control API (155 RPCs mirrored in the in-memory fake)
  -> points (memory + disk snapshots) on a real virtax cluster

One point primitive, three governed lanes:
  agent branches | Postgres branches | warm ingress pool
  shared egress policy + human review gate + attestation chain
```

Layers: transport (endpoint/auth parity with `vx`, leader following,
TLS for `https://`, plaintext `:7400` only on the cluster LAN) ->
convert/models/ids/errors (typed resources, kebab-case failure codes)
-> sync/async clients -> `virtax.testing` fake -> Branchbox core.
Detail: [ARCHITECTURE.md](../ARCHITECTURE.md), [API.md](API.md).

## Security model (fail-closed, not fail-open)

- **Egress:** default off. Allowlist entries are canonicalised
  (adjacent/overlapping CIDRs merged per port+protocol, digest is
  spelling-invariant), compiled to virtax rules **and** a default-deny
  eBPF classifier, then both artefacts are read back and proven to
  enforce exactly the canonical set. Host-bit CIDRs such as
  `203.0.113.10/24` are rejected instead of silently widening to
  `/24`; a bare allowlist entry means TCP, never TCP+UDP; IPv6,
  catch-all and split-catch-all are refused, never dropped.
  Judge-runnable: `python3 examples/policy_proof.py`.
- **Positive control:** egress claims come from a real cluster where
  open reached everything, allowlist reached only the allowed host,
  and off reached nothing (`positive_control: true`).
  [BOXD_PROOF.md](BOXD_PROOF.md)
- **Review gate:** `review()` binds both filesystems' fingerprints
  into a digest and refuses unhashed entries; `keep_approved()`
  freezes the winner, recomputes it, and keeps it frozen through
  the keep, so a branch changed after review cannot ride the old
  approval.
- **Attestation:** hash-chained timeline bundle; identity fields
  (branch/machine/point/egress/verified) are bound into the digest,
  so a tampered, reordered or re-labelled step fails verification.
- **Prompt-injection containment:** real machines 8/8 runs,
  32/32 channels blocked; provenance guard claims
  `injection_actions` only. [PROMPT_INJECTION.md](PROMPT_INJECTION.md)
- **Known upstream limits, disclosed:** allow rules alone do not
  close egress (documented default-allow semantics, refused in
  code); fork/rollback egress non-inheritance is restated on every
  fork; gateway-DNS forwarding under rule sets is upstream #2092
  (fix after 0.1.21), so an allowlist cannot close it client-side.
  [UPSTREAM_FINDINGS.md](UPSTREAM_FINDINGS.md)

## Feature status audit

| Feature | Status |
|---|---|
| Fork/checkpoint branches | Live captured legs; no single all-legs run claimed |
| Egress containment | Live positive control; upstream gateway-DNS #2092 disclosed |
| Review/keep-approved gate | Unit + fake proven; traction 0 |
| SDK parity | 177/177 methods unit proven |
| Postgres fork | Live 3/3 proof131 |
| eBPF | Live nested-guest; production-host loading not claimed |
| Clean-clone check | Offline: `python3 examples/clean_clone_check.py` |

## Egress containment evidence surface

Captured real-cluster differential: off reached nothing, allowlist only the allowed host, open everything (`positive_control: true`); real-machine prompt-injection containment 8/8 runs, 32/32 channels blocked. No new live claim is made here. Same-network traffic and gateway-DNS #2092 remain disclosed limits.

## Failure behaviour (what breaks, and how it fails)

| Failure | Behaviour |
|---|---|
| who_is stream reset (RST_STREAM) | Host probe falls back to `machine.list()` exact-address + expected-id verification, labelled `machine-list` / `machine-list-client`; wrong machine or missing error never passes (proof97, proof135). |
| Cut-short fork stream | Bounded retry only for transient truncation; outcome-unknown, hash mismatch and permission errors never retry, because the branch may already exist. |
| Transactional step exits non-zero / raises | Rewind to the pre-step point; egress preset preserved, never silently widened. |
| Duplicate service names at create | Refused (ambiguous slot binding), with regression test. |
| whois response without machine id | `found` requires a machine id; `found=true, machine=null` is impossible. |
| Launcher argv ambiguity | Mode inference is exact-match only; a guest arg containing `host`/`whois` as a substring cannot flip the mode. |
| Scorer inflation | Live-evidence scoring is anchored and deduped: prose substrings award 0, a duplicated Postgres line is one streak, guest/host points require explicit `guest_echo=true` AND `host_probe=true` plus cleanup. |
| Cleanup leak | Cleanup is itself a scored leg in the live proof packages; a leak fails the run. |
| Bad config / unsafe image string | Exit 2 with a classified short line; every exit prints one short result line, including crashes before the first leg. |

## Captured live legs (sum, not a single run)

- Guest/host PASS proof97 (guest attempts=1, host attempts=59,
  `host_via=machine-list`, cleanup=true), host re-verified proof135
  (`host_via=machine-list-client`).
- Postgres fork 3/3 consecutive PASS proof131, `gate_3x=true`.
- Strict score 100 is the mechanical sum of captured legs.
  No single all-legs runner run is claimed; external traction is 0.
  Ledger: [LIVE_EVIDENCE.md](LIVE_EVIDENCE.md).

## Benchmark (existing captured data only)

Reproduce the table from the captured samples already in
[BOXD_PROOF.md](BOXD_PROOF.md):

```bash
python3 examples/benchmark_table.py
```

Re-measure on your own cluster:

```bash
VIRTAX_API=<host> VIRTAX_API_KEY=<key> \
  PYTHONPATH=src python3 examples/benchmark_real.py --repeats 3
```

## One-command quickstart

```bash
python3 examples/quickstart_async_postgres.py          # labelled fake
python3 examples/quickstart_async_postgres.py --real   # real cluster
```

Async sandbox -> checkpoint -> fork -> run on the branch -> keep
winner, with Postgres-shaped env/args (unix socket only, egress off).

## Verify in five minutes

1. Pick ONE: PyPI path (Python 3.10+) `pip install branchbox && branchbox doctor`, OR clean-clone path (Python 3.10+, no pip install, no grpcio/protobuf needed) `python3 examples/clean_clone_check.py`. External Muse clean-clone check passed=true 1 Jan 2027, 12s, Python 3.12, no install; feedback fixed in 3dbcf13 — offline smoke only, not live-cluster proof.
2. `python3 examples/policy_proof.py`
3. `python3 examples/benchmark_table.py`
4. `PYTHONPATH=src python3 -m unittest discover -s tests`
5. [DOSSIER.md](DOSSIER.md) claim-by-claim index.
