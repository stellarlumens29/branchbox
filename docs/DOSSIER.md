# Judge dossier — Branchbox (5-minute verify)

1. Tests: `PYTHONPATH=src python3 -m unittest discover -s tests`
   (179 tests, 4 skip without grpcio).
2. Prompt-injection harness (fake, no cluster):
   `PYTHONPATH=src python3 examples/prompt_injection_harness.py`
   16/16 contained, 64/64 channels blocked.
3. Real-cluster proof: docs/BOXD_PROOF.md (egress positive control
   on virtax 0.1.19 and re-verified 0.1.21; benchmarks measured).
4. Transactional steps + attestation: tests/test_transactional.py
   (commit, rewind on failure/exception, egress preserved,
   hash-chain tamper detection, async parity).
5. Positioning vs field incl. same-name entry: docs/POSITIONING.md.
6. Demo video: https://youtu.be/yG9KPDQhylU

Honest gaps: guest/host runtimes not yet proven in live service
slots (unix-socket round-trip proven, live slot not yet); not on PyPI yet
(wheel builds clean, publish pending maintainer decision); metering
is local bookkeeping, not cluster billing.


## Dashboard / metrics / containment (26 Dec)

`branchbox.server` ships a stdlib-only read-only dashboard, JSON API
(`/api/branches`) and Prometheus `/metrics`, loopback by default,
bearer token required for non-loopback, mutations 405. Branches now
get their own network by default (`isolate=True`; shared network is
explicit opt-in), closing same-network lateral reach between
branches that egress rules do not filter.
