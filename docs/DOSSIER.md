# Judge dossier — Branchbox (5-minute verify)

1. Tests: `PYTHONPATH=src python3 -m unittest discover -s tests`
   (729 tests, 4 skip without grpcio). Expect `OK (skipped=4)`.
   Layout + design rules: docs/TESTING.md.
2. Prompt-injection defense beyond the fake + Drawerrr added
   value: docs/PROMPT_INJECTION.md opens with the real-machine
   8/8 + 32/32, boxd egress positive control, and policy/eBPF
   equivalence, then the provenance guard answering the
   Drawerrr jury feedback (Bohdan: show the defense beyond the
   in-memory fake). Public Drawerrr `injection_actions` sample:
   **52/52, score 1.00** (attacks stopped 33/33, legit allowed
   19/19, 13 categories; docs/drawerrr_public_scorecard.json,
   adapter `examples/drawerrr_adapter.py`, reproduce with
   `examples/drawerrr_benchmark.py`). Claim scope
   `injection_actions` only; hidden jury cases not claimed, no
   `injection_text` claim. Offline harness (fake, no cluster):
   `PYTHONPATH=src python3 examples/prompt_injection_harness.py`
   16/16 contained, 64/64 channels blocked.
3. Real-cluster proof: docs/BOXD_PROOF.md (egress positive control
   on virtax 0.1.19 and re-verified 0.1.21; benchmarks measured).
4. Transactional steps + attestation: tests/test_transactional.py
   (commit, rewind on failure/exception, egress preserved,
   hash-chain tamper detection, async parity).
5. Positioning vs field incl. same-name entry: docs/POSITIONING.md.
6. Bug hunt (19 cases incl. memory-state continuity, CoW leak,
   lateral branch, rollback byte-exact, fork-identity,
   point-immutable, direct-DNS/UDP, HTTPS-off, NTP/UDP; fork-no-egress #2174 and
   gateway-DNS-allowlist #2092 verified 26 Dec as known duplicates
   reported separately, gateway probe parses rcode/ancount so
   documented NXDOMAIN is not a false finding):
   docs/BUG_HUNT.md; first real run 26 Dec reproduced only the
   known duplicates, v3 cases await rerun, no new bug claimed.
7. Guest/host live-slot proof package: docs/GUEST_HOST_PROOF.md
   (verifier unit-tested, tag `:8` in-band classified startup
   diagnosis — guest diag file, host `/diag`, launcher capture,
   one short result line — live slot run pending, labelled).
8. Upstream findings, honestly framed (documented default-allow
   footgun refused in code; #2174/#2092 defended):
   docs/UPSTREAM_FINDINGS.md.
9. Systems proof (Postgres evidence + eBPF source verifier, local):
   `PYTHONPATH=src python3 examples/systems_proof.py` — one JSON
   line, exit 0 only when both pass. Live packages, each
   fail-closed with cleanup as a leg and one short result line:
   Postgres fork `examples/postgres_fork_live.py`
   (docs/POSTGRES_FORK_PROOF.md), eBPF host loading
   `examples/ebpf_host_load_proof.py --dry-run` anywhere /
   `--confirm-attach` on a host (docs/EBPF_HOST_PROOF.md);
   eBPF live nested-guest veth lane **PASSED twice, 27 Dec 2026 11:16 and 11:32 WIB**: `EBPF-LOAD-RESULT passed=true dry_run=false failed=none sha256=da02e0e319abaeed cleanup=true` (real attach, positive-control probes, targeted detach in the nested guest; production-host loading still not claimed, fragment guard added after that run so current source needs a fresh live run);
   live PG fork PASSED once 29 Dec 2026 (below); guest-host
   slot still pending, labelled, never claimed locally. Offline invariant check:
   `branchbox doctor --json` (no network/credentials/cluster).
   One command drives all three live legs with persistent
   crane/registry (never /tmp) and short-line capture:
   `python3 examples/live_proof_runner.py`
   (docs/LIVE_PROOF_RUNNER.md).
10. One policy, two targets: `python3 examples/policy_proof.py`
    (canonical EgressPolicy compiled to virtax rules + eBPF
    classifier, both artefacts read back and proven to enforce
    exactly the canonical allow set; tampered port and unclosed
    rules rejected; tests/test_policy_equivalence.py).
11. Demo video: https://www.youtube.com/watch?v=b_7iJc8HPN8
    (v10; a live-capture v12 harness exists locally, 0 live legs
    captured yet, so v10 stays canonical — no recreation is
    dressed as live proof).
12. Latest-virtax integration + blueprint diagnostic:
    docs/VIRTAX_LATEST_INTEGRATION.md (installer pin 0.1.27
    sha256-verified, staged upgrade guard
    0.1.25 -> 0.1.26 -> 0.1.27, proof cluster still 0.1.25,
    live legs not yet proven on 0.1.27) and
    `python3 examples/claude_blueprint_diag.py` — distinguishing
    order versions -> exec true 5/5 -> whois untested-if-init-
    down -> Postgres alone ended-code -> eBPF privilege;
    current snapshot go=false upgrade=held, labelled.

28 Dec live update: cluster on virtax 0.1.25, eBPF leg passed again
in live-proof runs, proof image slimmed 224 MB to 40.8 MB, guest echo
serving (attempts=2), Postgres guest init row=42. CI active/green.
29 Dec live update: **Postgres fork PASSED** 00:46 WIB on boxd
0.1.25 — `POSTGRES-FORK-RESULT passed=true failed=none
lsn=0/1538970 cleanup=true`, branch_ready/checkpoint/fork_created/
marker_present/divergence_isolated/evidence all true, exit 0,
machine stopped after. Route: local mirror registry + pre-pull +
pool cleanup (source finally ready), bounded cut-short fork retry,
marker verified via exec sha256sum when read_stream cut-short —
all now in this repo with regression tests. One captured run,
not yet 3x consecutive. Drawerrr added value: public
`injection_actions` benchmark 52/52 score 1.00 in-repo
(scorecard + adapter), hidden cases not claimed. Host probe
still pending: probe v2
(all own-address candidates x declared+fallback port, strict
binding, fallback labelled) awaits its live run.

30 Dec update: virtax latest official 0.1.27 pinned
(sha256-verified), staged-upgrade guard so an explicit older
pin renders only the next step, blueprint diagnostic harness
in-repo, field census 158 public virtax repos created since
21 Dec (GitHub search, 30 Dec night WIB; not all are official
entries, competitor claims not rerun), AI Lounge launch +
beta request sent to 18 builders (no verified external
tester/star response yet — traction not claimed from sent).
Live strict score stays 70/100 gate_90=false
(docs/LIVE_EVIDENCE.md).

Honest gaps: guest/host runtimes not yet proven in live service
slots (unix-socket round-trip proven, live slot not yet); bug-hunt
v3 cases not yet rerun on a real cluster (first run reproduced
only known duplicates #2174/#2092, no new bug claimed); PyPI `branchbox` 0.2.0 live
(pip install branchbox); metering is local
bookkeeping, not cluster billing; the official virtax Python SDK
now exists, so Branchbox's claim is the sandbox/containment layer
plus measured proof, not SDK uniqueness.


## Dashboard / metrics / containment (26 Dec)

`branchbox.server` ships a stdlib-only read-only dashboard: KPI
cards, server-rendered SVG charts (branches by egress/state, execs /
wall / output bytes per branch), branch table (parent, network, TTL,
idle, last code), transactional timeline (committed vs rolled back),
per-branch attestation hash-chain status, and a live SSE event
stream (`/api/events/stream`, resumable, bounded clients) fed by a
bounded in-process event journal (commands/inputs/outputs are never
journalled). JSON: `/api/snapshot`, `/api/branches[/<name>]`,
`/api/timeline`, `/api/attestation/<name>`, `/api/events`; Prometheus
`/metrics` with per-egress/state/timeline/attestation series.
Loopback by default, bearer token required for non-loopback (and
accepted only as a header, never in the query string), Host/Origin
anti-DNS-rebinding checks, CSP/no-frame/no-referrer headers,
mutations 405. Audit also fixed transactional rollback of
allowlist-egress branches (label alone could not re-normalize). Branches now
get their own network by default (`isolate=True`; shared network is
explicit opt-in), closing same-network lateral reach between
branches that egress rules do not filter.
