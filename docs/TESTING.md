# Testing

733 unit tests (4 skip when grpcio is absent), all against the in-memory fake control plane
(`virtax.testing.InMemoryControl`) — no cluster, no network, no
credentials. The suite runs in a few seconds.

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

No test framework dependency: the suite is plain `unittest`, so it runs
anywhere Python ≥3.10 runs. (pytest discovers it too if you have it.)

## Layout

| File | Covers |
|---|---|
| `tests/test_client.py` | SDK connect/env handling, TLS vs plaintext endpoints, machine lifecycle, exec/fs, capture/fork/rollback at SDK level, error classes. |
| `tests/test_namespaces.py` | Namespace parity surface: access, certificates, events, gateways, hosts, issuers, nodes, ports, registry, secrets (values never returned), usage, zones — sync and async. |
| `tests/test_gaps.py` | License flow, machine conveniences, `fs.read_stream`, failure-details decoding, leader following, arrival waits. |
| `tests/test_branchbox_hardening.py` | Egress presets reaching the wire, TTL reap + expired run, diff added/removed/changed, snapshot truncation + `max_files`, metering, keep/rollback correctness, name collisions, async fan-out concurrency, CLI `--fake` chain. |
| `tests/test_async_branchbox.py` | Async fork/run_all/diff/keep end to end. |
| `tests/test_edge_cases.py` | Egress validation forms (dict entries, port ranges, protocols, deny rejection), pure `compute_diff` (unknown/truncated/type-change), partial-failure cleanup for fork / keep_winner / rollback, metering byte counts (str + bytes input), CLI state-file guards, async failure paths (`return_exceptions`, expired reap). |
| `tests/test_audit_fixes.py`, `tests/test_audit_hardening2.py`, `tests/test_audit_fixes2.py` | Audit regressions: egress costumes (capital/split/mapped/NAT64/empty), marker-verified forks, snapshot bounds/traversal/special files, exec caps, CLI state permissions, async fork leak. |
| `tests/test_features.py` | Hibernate-while-deciding, pin, nested fork lineage, idle scale-to-zero, CLI review gate across processes, transport endpoint/plaintext guards. |
| `tests/test_audit_fixes3.py` | Audit round 3 regressions: rollback identity/TTL/metering preservation, per-branch network lifecycle (named, removed on discard, no fork-failure leak), malformed attestation/dashboard input, non-ASCII auth header, event-journal seq race, raw-egress fail-open, CLI state validation/persistence, endpoint and bytes-input guards. |
| `tests/test_audit_gate_ci.py`, `tests/test_security_h1_h5.py` | Gate/CI audit regressions: attestation identity binding, truncated-review refusal, keep TOCTOU freeze, snapshot re-list guard, SHA-pinned actions + publish test gate + dependency bounds, eBPF targeted detach, dashboard connection cap/TLS warning, CLI state validation, boot-disk-by-name, bounded stream queues; SDK fail-closed egress/ingress/leader guards. |
| `tests/test_prompt_injection.py` | Prompt-injection containment harness (`examples/prompt_injection_harness.py`): 8 poisoned fixtures (README/email/tool-output/webpage/calendar/code-comment/PDF/chat) fully obeyed inside egress-off and allowlist branches, 4 exfiltration channels each — nothing leaves the branch, diff exposes the attempt, rollback is byte-exact, canary stays only in its original file; legitimate control kept through the review gate; stale-review control rejected; negative controls (open egress leaks, allowlisted attacker is the documented limitation). See docs/PROMPT_INJECTION.md. |
| `tests/test_bug_hunt.py` | Bug-hunt classifier (19 cases: closed egress/CoW/lateral/direct-DNS/HTTPS/NTP vs point-semantics memory/rollback/fork-identity/point-immutable vs reachability controls; missing probe is inconclusive, never clean) plus fake-box helper tests for memory-state continuity/reset and CoW leak/no-leak. Real-cluster suite in `examples/bug_hunt_real.py`, docs/BUG_HUNT.md. |
| `tests/test_audit_highs_round4.py` | Round-4 high audit: ingress publish gate (allocate/create/point require explicit `from_`), eBPF split catch-all + forged-source verifier, evidence non-dict fail-closed, egress scoped/bounded inputs, fork name-reservation + discard race, snapshot validate-before-wake, CLI duplicate machine/network state ids, sweep dedupe/id/short-line hardening. |
| `tests/test_transactional.py` | Transactional commit/rewind, egress preserved on rewind, attestation hash-chain tamper/reorder detection, async parity. |
| `tests/test_dashboard_deep.py`, `tests/test_dashboard_containment.py` | Dashboard KPI/SVG/timeline/attestation/SSE/Prometheus, token/header-only auth, anti-DNS-rebinding, XSS escaping, mutation 405, slow-client drop. |
| `tests/test_live_proof_runner.py` | One-command live proof runner (`examples/live_proof_runner.py`): tmp state/loopback/latest refused, crane migrated to persistent state and version-verified, registry started with persistent `--disk` and reused, cluster.toml block surgery tomllib-validated with backup, all legs short-line-only, API env auto-discovery (env file / cluster.toml / .virtax-state key, sources only), classified registry failure reasons, eBPF veth confirm-by-default with dry-run never counting as live. |
| `tests/test_category_audit_upgrades.py` | Category-audit regressions: prepared push/PR CI matrix + wheel-contents job validated in `docs/workflows/` with pending-activation disclosure (asserting unpushed local workflow state once made a fresh clone red), live-workflow defaults name only proven releases, dependabot bounded/grouped, SECURITY/CONTRIBUTING present, package versions agree, README/TESTING/DOSSIER test counts match the suite, dashboard every non-GET verb is a clean 405 with CSP and security headers on success. |
| `tests/test_maximize_round2.py` | Maximize round 2: allow= misuse refused, split-deny/tcp+udp closure, async rewind + sync/async method-set parity, eBPF strict inputs + fragment guard, Postgres evidence exactly-True, dashboard malformed snapshots/negative counters/IPv6 loopback, CLI duplicate JSON keys, `scripts/verify_dist.py` wheel/sdist contract, stale-claim and supply-chain file checks. |
| `tests/test_supply_chain.py` | Supply-chain checker: repo passes, and each weakening is caught — tag-pinned actions, persisted credentials, write-all/pull_request_target/secrets/pipe-to-shell, unbounded pip/pyproject deps, missing timeouts/permissions, ungated publish, id-token outside publish job, dependabot cooldown/limit removal, tracked secret/state files and secret-shaped content. |
| `tests/test_guest_host_proof.py` | Guest/host live-slot proof (`examples/guest_host_live_slot.py`): pure verdict/parsing/whois/probe helpers plus the full client verifier against a fake client — every leg failing, cleanup failure failing the run, leaked-machine refusal. Live recipe in docs/GUEST_HOST_PROOF.md. |

| `tests/test_host_probe_v2.py` | Host probe v2 candidate enumeration (wrong route-source candidate cannot mask the real one, fallback-port pass labelled, loopback/oversized/non-int-port fail closed) + fork marker cut-short retry/exec-sha256sum fallback (mismatch never retried) + Postgres fork cut-short classifier. |
| `tests/test_policy_equivalence.py` | One-policy-two-targets: CIDR merge + spelling-invariant digest, egress-off empty policy, decision function, costume refusals (catch-all/split across ports/IPv6/bool+float port), entry cap during iteration, and equivalence negative controls — tampered eBPF port, tampered virtax range, unclosed rules, extra narrowing deny, catch-alls opening instead of closing, protocol-less allow, malformed artefacts answering False. |

## Prompt-injection containment harness

`PYTHONPATH=src python3 examples/prompt_injection_harness.py` prints the
results table published in the README. The simulated agent obeys each
poisoned fixture; the egress gate evaluates the actual wire config
Branchbox created on the branch machine, because the in-memory fake does
not enforce network policy itself. That distinction is deliberate and
labelled in the harness docstring.

## Design rules the tests pin down

- **Failure cleanup is part of the API.** A fork that fails halfway
  discards the branches it already made; `keep_winner` attempts every
  discard and reports all failures together; a failed rollback leaves
  the replaced branch untouched. These are tested with fault injection,
  not just happy paths.
- **Validation happens before creation.** Bad egress presets, fork
  counts, and list-length mismatches raise `ValueError` before any
  machine exists.
- **The fake is labelled.** CLI `--fake` output and state files say so;
  mixing a fake state file with real mode (or vice versa) is rejected.
- **Secrets never come back.** The secret-store tests assert values are
  write-only through the SDK surface.

## Beyond unit tests: real-cluster verification

Unit tests prove the SDK's logic against a fake; they do not prove it
against virtax itself. That proof is the `branchbox-real-demo` GitHub
Actions workflow: it installs virtax single-node on a free runner
(kernel 7.0, `/dev/kvm`), generates the protobuf descriptor from the
official protos, and runs `examples/branchbox_demo.py --real` end to
end — sandbox, checkpoint, fork 3 branches with different egress
presets, run, diff, meter, keep winner, rollback.

Passing run:
https://github.com/stellarlumens29/branchbox/actions/runs/53273541023

## Adding a test

1. Put it in the file whose area it covers; new failure-path tests go in
   `tests/test_edge_cases.py`.
2. Use `InMemoryControl` (sync) or `AsyncFakeTransport` (async) — never
   a real endpoint.
3. For TTL behaviour inject a fake clock (`Branchbox(client, clock=...)`)
   instead of sleeping.
4. Run the full suite; update the count in `README.md` and here.
