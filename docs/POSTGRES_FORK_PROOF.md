# Postgres fork live proof

> **Status update 1 Jan 2027 (supersedes stale status below):** guest/host PASS proof97 (passed=true, host_via=machine-list), Postgres fork 3/3 PASS proof131 (gate_3x=true), strict mechanical leg score 100 with host repo-code re-verify caveat. Canonical ledger: [LIVE_EVIDENCE.md](LIVE_EVIDENCE.md) / [DOSSIER.md](DOSSIER.md). Lines below are the dated record at time of writing.

Status: **PASSED live once** — boxd virtax 0.1.25 cluster,
29 Dec 2026 00:46 WIB, exit 0:
`POSTGRES-FORK-RESULT passed=true failed=none lsn=0/1538970 cleanup=true`
with branch_ready, checkpoint, fork_created, marker_present,
divergence_isolated and evidence all true; machine stopped,
cleanup true. Route that got there (each step a changed
variable, never a repeated failed one): mirror
`postgres:17-alpine` to a local registry + pre-pull disk +
pool cleanup (source finally ready after layer-incomplete),
bounded fork retry only on `unavailable/cut-short`
(file stream ended early), and checkpoint-marker verification
via exec `sha256sum` when `fs.read_stream` cut-short — the
retry + marker fallback are now in this repo
(`examples/postgres_fork_live.py`, `src/branchbox/core.py`,
`tests/test_host_probe_v2.py`). Honest bound: ONE captured
run, not yet 3x consecutive; claim exactly that.

## What it proves (one virtax point, database lane)

`examples/postgres_fork_live.py` boots a Postgres source machine
(egress off, own network, unix-socket-only trust auth — no
password, nothing on TCP), seeds a marker row, `CHECKPOINT`s,
captures a virtax point (memory + disk), forks one branch
machine from that point on its own isolated network, and
requires every leg exactly true:

| Leg | Requirement |
|---|---|
| `source_ready` | `pg_isready` accepting + `SELECT 1` on the source (4GiB shape; a source that stops before ready is detected via machine phase/ended code, retried once on a fresh machine, else classified `source-ready:machine-stopped`) |
| `seed_written` | marker row `(1, 'pre-fork')` written and read back |
| `checkpoint` | virtax point captured from the running source |
| `fork_created` | branch machine forked from that point, egress off |
| `branch_ready` | `pg_isready` accepting + `SELECT 1` on the branch |
| `marker_present` | pre-fork marker row present on the branch |
| `divergence_isolated` | branch-only row present on branch, absent on source |
| `evidence` | fail-closed bundle: plan valid, accepting, WAL replay complete (`pg_is_in_recovery() = f`), valid `pg_current_wal_lsn()`, `SELECT 1` |
| `cleanup` | branch, source, and point all removed |

## Run (real cluster)

Or one command with the guest/host + eBPF legs:
`python3 examples/live_proof_runner.py`
(docs/LIVE_PROOF_RUNNER.md).

```sh
VIRTAX_API=<cluster> VIRTAX_API_KEY=<key> \
  python3 examples/postgres_fork_live.py
echo "exit=$?"
```

Capture only the first line plus exit code:

```
POSTGRES-FORK-RESULT passed=true failed=none lsn=0/16B3748 cleanup=true
```

On failure the short line names the exact stage and classified
reason, e.g. `reason=source-ready:timed-out` or
`reason=fork:no-such-image`; the following
`POSTGRES-FORK-PROOF {json}` line carries per-leg errors
(sanitized, no raw log text, no secrets).
`BRANCHBOX_PG_QUIET=1` prints only the short line.

Knobs: `BRANCHBOX_PG_IMAGE` (default
`docker.io/library/postgres:17-alpine`; the image must carry
`initdb`/`postgres`/`psql`/`pg_isready` on PATH),
`BRANCHBOX_PG_TIMEOUT` (overall seconds, default 600),
`BRANCHBOX_PG_READY_TIMEOUT` (per-machine readiness, default
180). Exit codes: `0` all legs passed; `1` a leg failed;
`2` bad config (nothing was created).

## Honesty boundary

This is a point fork of a running Postgres machine, not a
reimplementation of Postgres storage and not WAL-shipping
branching: the branch carries on from the captured memory+disk
instant on an isolated network, governed by the same
egress/review/attestation layer as an agent branch. Scale-to-zero
is the Branchbox hibernate/wake path, not measured by this
proof. The local evidence shape is judge-runnable without a
cluster via `examples/systems_proof.py`; that command does not
claim a live fork.

Boot drops root to the `postgres` user explicitly
(`gosu`/`su-exec`): overriding the image command bypasses
the entrypoint that normally does this, and initdb/postgres
refuse to run as root — that is why `source_ready` never
passed on the first live run. Machine/point names are unique
per run so a leaked resource cannot collide with the next run.
