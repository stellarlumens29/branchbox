# Contributing

> **Status update 1 Jan 2027 (supersedes stale status below):** guest/host PASS proof97 (passed=true, host_via=machine-list), Postgres fork 3/3 PASS proof131 (gate_3x=true), strict mechanical leg score 100 with host repo-code re-verify caveat. Canonical ledger: [LIVE_EVIDENCE.md](docs/LIVE_EVIDENCE.md) / [DOSSIER.md](docs/DOSSIER.md). Lines below are the dated record at time of writing.

## Run the suite

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

Plain `unittest`, no cluster, no network, no credentials — everything
runs against the in-memory fake control plane (`virtax.testing`).
A push/PR CI workflow (Python 3.10–3.13 + sdist/wheel contents
check) is prepared and test-validated in `docs/workflows/`, but is
**not active on the remote yet** (pending a workflow-scope
credential; see `docs/workflows/README.md`) — run the suite locally
and `python3 scripts/verify_dist.py` after building distributions.
`python3 scripts/check_supply_chain.py` checks the supply-chain
contract offline (see `docs/SUPPLY_CHAIN.md`).

## House rules that tests enforce

- **Fail closed.** Bad egress, unverified branches, truncated review
  snapshots, and malformed state raise or refuse; they never widen
  access or silently succeed.
- **Failure cleanup is part of the API.** A half-failed fork/keep/
  rollback cleans up after itself and reports every failure.
- **Claims carry evidence.** Measured, fake-tested, and
  not-yet-proven are labelled as such in README/docs. A live proof
  is claimed only from its short result line exiting 0 on a real
  cluster/host, with cleanup as a leg — never from a dry run.
- **Secrets never come back.** Secret-store values are write-only
  through the SDK surface, proof output is short classified lines,
  and full logs stay in owner-only state files.
- **Counts stay honest.** When you add tests, update the test count
  in README.md and docs/TESTING.md in the same change; a test checks
  they agree with the suite.

## Pull requests

Keep changes scoped, add a regression test for every fix (failure
paths belong in `tests/test_edge_cases.py` or the audit file for the
area), and say plainly in the PR what is proven vs. only unit-tested.
