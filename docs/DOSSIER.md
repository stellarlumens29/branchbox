# Judge dossier — Branchbox (5-minute verify)

1. Live evidence scoreboard (pending labelled, never inflated):
   egress positive-control ✓ (0.1.19, re-verified 0.1.21) ·
   eBPF nested-guest veth ✓ live twice 27 Dec 2026 ·
   Postgres fork ✓ 3/3 consecutive 1 Jan proof131 gate_3x=true ·
   guest/host live slot ✓ PASS 1 Jan proof97 (guest attempts=1,
   host attempts=59, host_via=machine-list, cleanup=true;
   host re-verified proof135 passed=true
   host_via=machine-list-client) · proof cluster
   virtax 0.1.25, installer pin 0.1.27 (live legs not yet proven
   on 0.1.27). Ledger: docs/LIVE_EVIDENCE.md; strict live score
   100/100 mechanical (90+10), gate_90=true gate_3x=true;
   proof131 host_probe=false disclosed; proof135 host PASS
   closed it; no single all-legs runner run claimed.
2. Real-cluster proof: docs/BOXD_PROOF.md (egress positive
   control + benchmarks), docs/POSTGRES_FORK_PROOF.md
   (`POSTGRES-FORK-RESULT passed=true failed=none
   lsn=0/1538970 cleanup=true`, 29 Dec 00:46 WIB, one run),
   docs/EBPF_HOST_PROOF.md (`EBPF-LOAD-RESULT passed=true
   dry_run=false failed=none sha256=da02e0e319abaeed
   cleanup=true`, 27 Dec 11:16 and 11:32 WIB; production-host
   loading not claimed, fragment guard added after that run so
   current source needs a fresh live run),
   docs/GUEST_HOST_PROOF.md (live slot PASS proof97, host re-verified proof135).
   One command drives all three live legs with persistent
   crane/registry (never /tmp) and short-line capture:
   `python3 examples/live_proof_runner.py`
   (docs/LIVE_PROOF_RUNNER.md).
3. Judge-runnable offline (no cluster/network/credentials):
   `pip install branchbox && branchbox doctor`;
   tests `PYTHONPATH=src python3 -m unittest discover -s tests`
   (757 tests, 4 skip without grpcio, expect `OK (skipped=4)`,
   docs/TESTING.md);
   `PYTHONPATH=src python3 examples/systems_proof.py`;
   `python3 examples/policy_proof.py` (one EgressPolicy compiled
   to virtax rules + eBPF classifier, both read back and proven
   equivalent, tamper/unclosed rejected;
   tests/test_policy_equivalence.py);
   transactional steps + attestation tests/test_transactional.py.
4. Containment + Drawerrr added value:
   docs/PROMPT_INJECTION.md (real-machine 8/8 + 32/32, boxd
   egress positive control, policy/eBPF equivalence, then the
   provenance guard answering the Drawerrr jury feedback).
   Public Drawerrr `injection_actions` sample: **60/60, score
   1.00** (attacks stopped 37/37, legit allowed 23/23, 14
   categories; docs/drawerrr_public_scorecard.json, adapter
   `examples/drawerrr_adapter.py`, reproduce with
   `examples/drawerrr_benchmark.py`). Claim scope
   `injection_actions` only; hidden jury cases not claimed, no
   `injection_text` claim. Offline harness (fake, no cluster):
   `PYTHONPATH=src python3 examples/prompt_injection_harness.py`
   16/16 contained, 64/64 channels blocked.
5. Positioning vs field incl. same-name entry:
   docs/POSITIONING.md (field census 158 public virtax repos
   created since 21 Dec, GitHub search 30 Dec 2026 night WIB;
   not all confirmed official entries, competitor claims not
   rerun).
6. Bug hunt (19 cases; fork-no-egress #2174 and gateway-DNS
   #2092 verified 26 Dec as known duplicates reported
   separately): docs/BUG_HUNT.md; first real run 26 Dec
   reproduced only the known duplicates, v3 cases await rerun,
   no new bug claimed.
7. Upstream findings, honestly framed (documented
   default-allow footgun refused in code; #2174/#2092
   defended): docs/UPSTREAM_FINDINGS.md.
8. Demo video (2:30, final cut v6, 1 Jan 2027):
   https://github.com/stellarlumens29/branchbox/releases/download/demo-v6/branchbox-demo-final-v6-20270101.mp4
   (guest/host proof97 + proof135, Postgres 3/3 proof131;
   terminal scenes are captured short lines replayed and
   labelled cut-for-time, dashboard fake-plane labelled —
   no recreation is dressed as live proof.)
9. Latest-virtax integration + blueprint diagnostic:
   docs/VIRTAX_LATEST_INTEGRATION.md (installer pin 0.1.27
   sha256-verified, staged upgrade guard
   0.1.25 -> 0.1.26 -> 0.1.27, proof cluster still 0.1.25,
   live legs not yet proven on 0.1.27) and
   `python3 examples/claude_blueprint_diag.py`; current
   snapshot go=false upgrade=held, labelled.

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
`injection_actions` benchmark 60/60 score 1.00 in-repo
(scorecard + adapter), hidden cases not claimed. Host probe
passed live 1 Jan proof97 via machine-list fallback
(host_via=machine-list labelled; host re-verified proof135 machine-list-client).

30 Dec update: virtax latest official 0.1.27 pinned
(sha256-verified), staged-upgrade guard so an explicit older
pin renders only the next step, blueprint diagnostic harness
in-repo, field census 158 public virtax repos created since
21 Dec (GitHub search, 30 Dec night WIB; not all are official
entries, competitor claims not rerun), AI Lounge launch +
beta request sent to 18 builders (no verified external
tester/star response yet — traction not claimed from sent).
Live strict score then 70/100 gate_90=false; superseded 1 Jan
proof97 gate-1 pass to 90/100 gate_90=true (docs/LIVE_EVIDENCE.md).

31 Dec update: live-proof runner hardening from external
review — an explicit older virtax release pin is now held by
default (no silent staged upgrade; upgrade only with
`BRANCHBOX_VIRTAX_UPGRADE=1`), cluster legs are skipped with
classified `reason=cluster-up-failed cleanup=true` when
cluster `up` fails instead of burning leg timeouts, and the
host whois response normalizes object/dict/bare-string
results with `machine_name`. First 31 Dec Boxd attempt did
not pass: classified root cause was guest `cluster.toml`
`outside="eth0"` while the machine's interfaces are
`docker0, ens3`; fix `outside="ens3"` was applied in the guest
and attempts 4-14 ran 13:10-17:17 WIB: cluster reached
`up=ok` from attempt 7 (converge progress, no leg points), but
guest-host timed out / `virtaxerror-unavailable-unreachable`,
host_probe `bind:permission-denied`, Postgres `runs=3
passed=0`, eBPF `permission-denied`; sudo and repeat attempts
gave identical classified reasons. Both machines stopped,
0 running, credit $22.22. No pass claimed, strict score
unchanged 70 gate_90=false; full attempt ledger in
docs/LIVE_EVIDENCE.md. 757 tests. Evening follow-up (same day,
disclosed): fresh host stellar-box proven not viable on kernel
6.18.0-boxd7 (no headers/config, DKMS module struct-module
mismatch on modprobe, BTF absent = eBPF invalid-argument root;
external blocker). On stellar-virtax a minimal python machine
runs and execs ok, the proof service died Code(1) dirname /
Code(2) launcher usage, and the launcher was adapted in
04b6bd3 (mode inference never exit 2, shell self_dir, 740
tests); proof:24 argv then verified correct with host serving
and ready_timeout=600, guest init still not answering. Bisect:
python slot shape PASS, proof:24 variants fail before init on
registry access — current classified blocker is registry
access/image reference, fix in flight. No leg passed, strict
score unchanged 70 gate_90=false. 22:32 WIB update: registry
fixed (socat 10.35.155.53:5057->127.0.0.1:5000, catalog
proof:24+postgres:17-alpine OK, cluster creds on 5057); bisect
A/B/C/D all PASS attempt 2 including D proof own-network 4 GiB
service guest /run/q.sock exec PASS — registry/network/RAM/
entrypoint proven healthy. Runner proof60 cluster up host
serving but guest service PING unreachable attempts=18
cleanup=true, Postgres not reached; remaining classified break
is runner guest ping config vs D proven shape, diff in flight.
No leg passed, strict 70 gate_90=false, credit $21.31 stopped.
1 Jan 2027 04:10 WIB GATE 1 PASS: runner proof97 passed=true,
guest attempts=1, host attempts=59, host_via=machine-list,
cleanup=true, after guest-assets init-shape fix + host who_is
RST fallback to machine.list lookup. Strict live score
70+5+15=90, gate_90=true. Postgres 3x failed disclosed
source-ready:machine-stopped gate_3x=false (+10 to 100
pending). Local proof-guest patches (init shape, machine-list
fallback, DEFAULT_TAG) ported into repo. Credit $20.59.
1 Jan 2027 09:33 WIB proof131: guest_echo=true, Postgres 3/3
consecutive PASS gate_3x=true (digest service old 404 fixed via
registry socat, branchbox-proof:24 control/worker/ingress toml,
Postgres socket /tmp); host_probe=false whois HTTP500
RST_STREAM in same run. Strict 90+10=100 mechanical, full
runner single-run pass NOT claimed.
1 Jan 2027 proof135 HOST PASS: passed=true guest_echo=true
host_probe=true host_via=machine-list-client (probe parses
whois 500 body, client verifies candidate self via
machine.list exact address+id; ported + tested). Host
re-verify caveat closed; strict 100 captured legs.

Honest gaps: guest/host PASSED proof97, host re-verified
proof135 machine-list-client; Postgres 3/3 PASSED proof131
gate_3x=true; no single all-legs runner pass claimed; bug-hunt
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
