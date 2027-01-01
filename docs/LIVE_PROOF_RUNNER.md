# One-command live proof runner

> **Status update 1 Jan 2027 (supersedes stale status below):** guest/host PASS proof97 (passed=true, host_via=machine-list), Postgres fork 3/3 PASS proof131 (gate_3x=true), strict mechanical leg score 100 with host repo-code re-verify caveat. Canonical ledger: [LIVE_EVIDENCE.md](LIVE_EVIDENCE.md) / [DOSSIER.md](DOSSIER.md). Lines below are the dated record at time of writing.

Status: runner ready and unit-tested with fakes
(`tests/test_live_proof_runner.py`). Its eBPF veth lane passed
live in the nested guest twice on 27 Dec 2026
(`EBPF-LOAD-RESULT passed=true dry_run=false failed=none
sha256=da02e0e319abaeed cleanup=true`); guest/host and Postgres
fork legs remain pending — not claimed. The runner itself
proves nothing beyond the legs it drives.

## Why

Guest/host, Postgres fork and eBPF each had a fail-closed proof
package, but the operator glue was shell history: crane
downloaded into `/tmp` (gone after reboot, registry contents
with it), a hand-started in-memory registry, hand-edited
`cluster.toml` (one run lost an opening quote), and three
commands with long JSON in the terminal. Each glue failure cost
a live run that proved nothing. This runner is that glue, in
the repo, tested.

## Run (inside the nested guest, repo root)

```sh
python3 examples/live_proof_runner.py
echo "exit=$?"
```

No env ritual. `VIRTAX_API` / `VIRTAX_API_KEY` are
auto-discovered as one pair from one trusted source: both
explicit env, both in a single env file (`BRANCHBOX_PROOF_ENV`,
`./.bug-hunt.env`, `./.branchbox.env`, `~/.branchbox.env`,
`$STATE/env`; parsed, never executed, owner-held and not
world-writable), or `cluster.toml` for the address
(`[cluster.api]` hostname, else control
`api_listen`/`listen`/`at`, else `[cluster] at`, port 7400)
plus the operator key virtax-install minted into
`.virtax-state/api-key` beside that same file. Halves are
never combined across sources -- a planted env file must not
redirect a real key to its endpoint -- and a lone explicit
value stays lone. Only the source prints
(`CLUSTER-RESULT ... api=cluster-toml key=virtax-state`),
never a value; discovered secrets are not copied into state.
`cluster.toml` itself is found at `BRANCHBOX_CLUSTER_TOML` /
`--cluster-toml`, else `./`, repo root, `~/`, parent, or one
level under `~/`.

The eBPF leg attaches live by default on the self-contained
veth proof (`--setup-veth`: disposable veth + peer netns
listener, probes reachable by construction; external probes
were unreachable inside the nested guest and the positive
control failed, proving nothing) — a forgotten confirm env
once turned a whole run into a dry run. `BRANCHBOX_EBPF_CONFIRM=0`
or `--no-confirm-ebpf` forces `--dry-run` (labelled, whole run
exits 1, never counts as host loading). Setting
`BRANCHBOX_EBPF_INTERFACE` switches to an operator interface
with external probes, where default-deny is an operator
decision: live attach there still needs explicit
`BRANCHBOX_EBPF_CONFIRM=1` / `--confirm-ebpf`.

## What it does, in order

1. **Persistent state** under
   `~/.local/share/branchbox-live-proof` (override
   `BRANCHBOX_PROOF_STATE` / `--state`), mode 0700. State under
   `/tmp` or `/var/tmp` is refused.
2. **Hash-verified persistent binaries**: a binary runs only
   when its sha256 matches a pin -- the virtax-install release
   pin in the runner, or for crane (whose upstream pin covers
   the release tarball) the binary hash recorded in
   `$STATE/bin/crane.sha256` when the tarball-verified
   bootstrap installed it. Persistent, PATH, `./`, beside
   `cluster.toml`, `~/`, `/tmp` and explicit-override copies
   are all hash-checked before any execution; a mismatch is
   never run, and with no pin to check against adoption is
   refused -- only the pinned bootstrap (go-containerregistry
   v0.22.1 tarball, sha256-checked before extraction, only the
   `crane` member taken; virtax-install pinned to the proof
   latest official release 0.1.27 (30 Dec 2026, rules
   15; live legs not yet proven on it, upgrade path
   0.1.25 -> 0.1.26 -> 0.1.27), never floating "latest") may install
   the binary. `BRANCHBOX_CRANE_BOOTSTRAP=0` /
   `BRANCHBOX_VIRTAX_INSTALL_BOOTSTRAP=0` opt out and fail
   closed.
3. **Persistent registry**: health means both
   `GET http://<registry>/v2/` and `/v2/_catalog?n=1` answer
   200 on the exact cluster-facing reference (default
   `10.0.2.15:5000`, override `BRANCHBOX_PROOF_REGISTRY` /
   `--registry`; loopback refused) — `/v2/` alone is just a
   listener a wedged daemon can answer while pushes hang,
   the catalog walks the `--disk` storage. If unhealthy,
   starts `crane registry serve --address <registry>
   --disk $STATE/registry-data` -- bound to the exact
   cluster-facing address only, never `0.0.0.0`: the registry
   is unauthenticated plain HTTP. It waits for health, writes
   a pidfile in state, and is stopped when the run ends
   (`registry_stopped=true` in the final line; a daemon that
   cannot be stopped fails the run) instead of being left
   listening. Binary and disk data both survive reboot; only
   the process needs the next runner invocation to restart
   it. A legacy wide-bound (`0.0.0.0`) daemon of ours is
   stopped and restarted bound exactly, never reused. A healthy
   registry the runner did not start (no pidfile, or the
   pidfile process is not this crane `--disk` daemon) is
   refused, not reused: the old hand-started in-memory
   registry answered `/v2/` exactly like a persistent one
   until reboot ate every tag. Stop it and re-run. A pidfile
   daemon that is ours but confirmed silent (extra health
   probes first, so a slow catalog walk is never killed) is
   stale: it still owns the port, so it is stopped
   (SIGTERM, grace, SIGKILL — never a pid that cannot be
   identified as our `--disk` daemon) and restarted fresh on
   the same disk data (`state=restarted`); unstoppable is
   classified `registry-stale-unstoppable`. A daemon started
   this run that never answers is stopped and the start
   retried exactly once instead of being left wedged.
   Failures carry one classified `reason=` token
   (`crane-not-found`, `external-registry`,
   `registry-address-in-use`, `registry-permission-denied`,
   `registry-not-answering`, ...) instead of a truncated
   slugified error; the full text stays in the state log.
4. **Proof image**: `examples/push_proof_image.sh
   <registry>/branchbox-proof:8` (tag override
   `BRANCHBOX_PROOF_TAG` / `--tag`, never `latest`) — auto-
   builds and pushes tag `:8`, manifest and blobs verified
   fail-closed before anything else moves. The verified
   manifest digest is required -- `manifest=ok` without
   `digest=sha256:...` does not count -- and everything
   downstream uses the digest-pinned reference
   `<registry>/branchbox-proof@sha256:...`, never the mutable
   tag, so a tag swapped in the unauthenticated registry
   after verification cannot change what the cluster pulls.
   The cluster credential is stripped from the build/push
   environment. A stopped docker
   daemon is auto-started (`PROOF_DOCKER_AUTOSTART=0`
   disables); failures carry a classified `reason=` in the
   short line (a bare `stage=build` once hid a broken
   Dockerfile quote for a whole live run). The registry is
   plain HTTP and docker/buildx speak HTTPS to non-loopback
   hosts (`server gave HTTP response to HTTPS client`), so
   the runner hands the script its persistent crane
   (`PROOF_CRANE`) and the image is built to an OCI layout
   and pushed with `crane push --insecure`; without crane
   the script merges the registry into docker's
   `insecure-registries` daemon config and restarts docker
   (`PROOF_DOCKER_CONFIG_INSECURE=0` disables that fallback).
5. **cluster.toml**: only after the image verifies. The two
   Branchbox service blocks are rewritten to the
   digest-pinned image reference (a mutable tag is refused;
   other blocks byte-preserved, original backed up
   to `$STATE/cluster.toml.bak`, result tomllib-validated
   before an atomic replace). Damage inside the managed
   Branchbox blocks (lost quote), inline
   `guest_services = [...]` keys, and `[cluster.guest_services]`
   table form are repaired/replaced instead of wedging every
   run as `toml-invalid` (including multiline inline arrays
   and dotted `cluster.guest_services = [...]` at root);
   damage outside the managed blocks
   restores the last good state backup, else fails classified
   and leaves the file untouched. Schema gate before writing:
   `[cluster]` + at least one `[[control]]` and one
   `[[worker]]` (no worker = every machine dies
   `no-worker-room`), no duplicate service names or host
   `at` addresses, whois address inside the overlay CIDR
   (moved to network+10 on a custom CIDR; the client probes
   the listed address), and `[release] version` pinned to
   the pinned release 0.1.27 — `latest`/absent would let
   converge upgrade the cluster past the irreversible rules
   rise. Path: `BRANCHBOX_CLUSTER_TOML` /
   `--cluster-toml`, else the discovery order above. Then
   `virtax-install up <cluster.toml>`
   converges the cluster (binary hash-verified exactly like
   crane).
6. **Leaked-asset sweep** before converge
   (`examples/cleanup_leaked_assets.py`): removes only
   Branchbox proof assets (`branchbox-guest-host-proof*`,
   `branchbox-pg-*` machines/points/disks/networks) leaked by
   earlier failed runs, so they cannot hold worker room and
   kill service-machine create or the legs `no-worker-room`.
   Operator assets are never touched; counts fold into
   `CLUSTER-RESULT ... assets_removed=N assets_sweep=ok|failed`.
7. **Live legs**, each attempted even if another fails:
   guest/host (`BRANCHBOX_PROOF_IMAGE` set to the
   digest-pinned reference; the leg refuses a mutable tag),
   Postgres fork, eBPF (last, so its default-deny
   window cannot disturb the cluster legs). Full output goes
   to 0600 logs in `$STATE/logs/`; the terminal sees only
   short lines.

## Terminal contract

Seven short lines, nothing else — no raw logs, no ids, no
secrets:

```
REGISTRY-RESULT state=started ref=10.0.2.15:5000 disk=persistent crane=persistent
PROOF-IMAGE-RESULT image=10.0.2.15:5000/branchbox-proof:8 manifest=ok digest=sha256:... blobs=N tags=ok
CLUSTER-RESULT up=ok exit=0 api=cluster-toml key=virtax-state assets_removed=N assets_sweep=ok
BRANCHBOX-PROOF-RESULT passed=true failed=none ... cleanup=true
POSTGRES-FORK-RESULT passed=true failed=none lsn=... cleanup=true
EBPF-LOAD-RESULT passed=true dry_run=false failed=none sha256=... cleanup=true
LIVE-PROOF-RESULT passed=true registry=true image=true cluster=true guest_host=true postgres=true ebpf=true registry_stopped=true results=<path> sha256=<prefix>
```

A leg that prints no short line gets a synthesized
`passed=false ... reason=<leg>:no-short-line` — silence never
passes. The same short lines plus per-leg exit codes are saved
to `$STATE/results/live-proof-<stamp>-<pid>.txt` (0600); the
final line carries its sha256 prefix. Exit codes: `0` every
live leg passed; `1` a leg failed (or eBPF was dry-run);
`2` bad config, nothing run. A second concurrent run is
refused by a state lockfile (stale locks from dead pids are
reclaimed).

## Knobs

| Env | Default | Meaning |
|---|---|---|
| `BRANCHBOX_PROOF_STATE` | `~/.local/share/branchbox-live-proof` | persistent state (never /tmp) |
| `BRANCHBOX_PROOF_REGISTRY` | `10.0.2.15:5000` | exact cluster-facing registry reference |
| `BRANCHBOX_PROOF_TAG` | `8` | proof image tag (bump per rebuild) |
| `BRANCHBOX_CLUSTER_TOML` | discovered (see above) | cluster file to converge |
| `BRANCHBOX_PROOF_ENV` | `./.bug-hunt.env` etc. | env file for API address/key discovery |
| `BRANCHBOX_CRANE_BIN` / `BRANCHBOX_VIRTAX_INSTALL_BIN` | pin-verified resolution | explicit binary paths (still hash-checked against the pin) |
| `BRANCHBOX_EBPF_CONFIRM` | unset = live on veth, dry on real iface | `1` confirms, `0` forces dry-run |
| `BRANCHBOX_EBPF_INTERFACE` | unset = veth `bbveth0` | set = operator interface, external probes |
| `BRANCHBOX_EBPF_ALLOW` | veth peer/32:18080 | comma list of `cidr:port[:proto]` |
| `BRANCHBOX_EBPF_PROBE_ALLOW` / `_DENY` | veth peer 18080 / 18081 | IP-literal probes, positive-controlled |
| `BRANCHBOX_EBPF_SUDO` | `1` | `0` disables `sudo -n` prefix when not root |

Per-leg proof docs: [GUEST_HOST_PROOF.md](GUEST_HOST_PROOF.md),
[POSTGRES_FORK_PROOF.md](POSTGRES_FORK_PROOF.md),
[EBPF_HOST_PROOF.md](EBPF_HOST_PROOF.md).
