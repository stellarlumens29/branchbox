# Guest/host live-slot proof

> **Status update 1 Jan 2027 (supersedes stale status below):** guest/host PASS proof97 (passed=true, host_via=machine-list), Postgres fork 3/3 PASS proof131 (gate_3x=true), strict mechanical leg score 100 with host repo-code re-verify caveat. Canonical ledger: [LIVE_EVIDENCE.md](LIVE_EVIDENCE.md) / [DOSSIER.md](DOSSIER.md). Lines below are the dated record at time of writing.

Status: proof package ready and unit-tested; live run pending.
Guest-init integration (30 Dec bedah): phase=None/unknown no
longer counts as running, the client proves init answers with
exec /bin/true 5/5 consecutive BEFORE attaching the guest
service, and add_service itself retries inside the readiness
window (already-attached counts, echo must still prove exact
reply). A dead init fails closed with host_probe labelled
untested, never attached into. Unit-proven against the fake
(transient init recovers and passes); live capture still
pending -- do not claim guest/host live pass from this.
Guest and host both report `serving` live (28 Dec, guest
attempts=2, host attempts=59) but the host_probe leg has not
passed. Probe v2 (29 Dec, this repo, awaiting live run) changes
the variable instead of retrying the same door: it enumerates
every own IPv4 candidate (UDP-route source, hostname, `ip addr`
global scope), asks /whois about each on the declared AND
fallback (8080) ports, and the verifier accepts only a
candidate with found=true, exact address echo, and exactly this
machine id — a fallback-port pass is labelled
`host_via=fallback` in the short line, never declared. The host
service now also serves real whois on the fallback port (same
service address, no wider bind) when the declared privileged
port cannot be bound, instead of /diag-only 503 forever. The runtimes
themselves are unit-tested over real unix-socket gRPC round trips
(`tests/test_runtime_signin.py`), and the verifier's pass/fail logic
is unit-tested against a fake client (`tests/test_guest_host_proof.py`) — this proof is the remaining step: exercising both
runtimes inside actual virtax guest/host service slots. Until a run
below exits 0 on a real cluster, do not claim the live slot works.

One file, three modes (`examples/guest_host_live_slot.py`): `guest`
and `host` are the services the cluster starts; `client` is the
operator-run verifier.

## Recipe (nested VM on boxd, virtax 0.1.21)

One command for this plus the Postgres/eBPF legs, with
persistent crane/registry and short-line capture:
`python3 examples/live_proof_runner.py`
(docs/LIVE_PROOF_RUNNER.md). The manual steps below are what
it automates.

1. Build the proof image — stock `python:3.12-slim` has neither
   the repo nor `grpcio`/`protobuf`, which is exactly why the
   26 Dec 2026 boxd run failed `guest_echo`/`host_probe`:

```sh
sh examples/push_proof_image.sh <registry>/branchbox-proof:8
# must print: PROOF-IMAGE-RESULT ... manifest=ok digest=sha256:... blobs=N tags=ok
```

   The image carries the repo at `/opt/branchbox` (layout
   preserved: `examples/` next to `src/`) plus `grpcio` and
   `protobuf` vendored at `/opt/branchbox/vendor` (never only in
   `site-packages`: a slot run reported grpcio missing there),
   and fails its own build if the SDK cannot import them from
   the vendor dir with the site module disabled (`python3 -S`).
   Bump the tag on every rebuild: the worker keeps a host service
   it finds matching its configuration, so a same-tag rebuild may
   never restart it. The push script is fail-closed: single
   platform, `oci-mediatypes=true`, no provenance/SBOM
   attestation index (one plain OCI manifest per tag), then it
   reads the registry manifest endpoint for the exact tag and
   requires HTTP 200, a `Docker-Content-Digest` matching the
   served bytes, one OCI image manifest (not index/list, not
   Docker media types), fetchable config + layer blobs (config
   platform checked, layers Range-fetched), and the tag in
   `tags/list` -- a tags list alone never proved a manifest
   exists, and a manifest alone never proved blobs fetch. Do
   not touch `cluster.toml` or restart until it prints
   `manifest=ok ... blobs=N`; `manifest=missing` names the
   failing stage (build-push / manifest / manifest-auth /
   manifest-parse / blob / config-platform / tags). The tag
   pushed and verified resolves to a digest: `cluster.toml`
   (both services) and `BRANCHBOX_PROOF_IMAGE` carry the
   digest-pinned reference
   `<registry>/branchbox-proof@sha256:<digest from the result
   line>`, never the mutable tag (the registry is
   unauthenticated; a swapped tag must change nothing, and
   the client leg refuses a bare tag). Loopback references
   (`localhost:5000/...`, `127.0.0.1:5000/...`) are rejected by
   the push script and by the client leg: verified through an
   operator tunnel they prove nothing about the cluster pull,
   and to a worker localhost is the worker itself. On the
   nested boxd setup, run the push script inside the nested
   guest with the guest-facing reference (e.g.
   `10.0.2.15:5000/branchbox-proof:8`) and make sure the
   registry there binds that exact guest-facing address
   (`10.0.2.15:5000`), never `0.0.0.0` (unauthenticated plain
   HTTP on every interface) and not `127.0.0.1` -- a
   loopback-bound registry serves the tunnel and refuses the
   cluster. Stop the registry when the run ends; do not leave
   it listening. If the image was pushed some other way, run
   `sh examples/push_proof_image.sh --verify-only
   <registry>/branchbox-proof:8` from inside the guest and
   require `manifest=ok` on that exact reference first. The service
   command is the image-root launcher `/branchbox-service`, never python + an absolute
   script path -- see the no-chroot diagnosis below.
   Use it for both services in step 2 and as
   `BRANCHBOX_PROOF_IMAGE` in step 3. The client leg needs the
   same two packages wherever it runs.

2. Add to `cluster.toml` and restart the cluster so both services
   are declared:

```toml
[[cluster.guest_services]]
name = "branchbox-echo"
image = "<registry>/branchbox-proof@sha256:<digest>"
command = ["/branchbox-service", "guest"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]

[[cluster.host_services]]
name = "branchbox-whois"
at = "10.64.0.10"
image = "<registry>/branchbox-proof@sha256:<digest>"
command = ["/branchbox-service", "host"]
```

   If you change `at`, pass the same address to the client as
   `BRANCHBOX_HOST_AT` (step 3); the verifier fails the listing leg
   on drift between the two instead of probing the wrong address.

3. From the repo root, run the client leg:

```sh
VIRTAX_API=<cluster> VIRTAX_API_KEY=<key> \
  python3 examples/guest_host_live_slot.py client
echo "exit=$?"
```

   Optional knobs (environment): `BRANCHBOX_HOST_AT` (host service
   IPv4 or IPv4:port, default `10.64.0.10`),
   `BRANCHBOX_PROOF_IMAGE` (proof machine image; the
   digest-pinned reference from step 1 — a mutable tag is
   refused, and the default stock slim image lacks the repo
   and deps),
   `BRANCHBOX_PROOF_TIMEOUT` (overall seconds, default 420),
   `BRANCHBOX_PROOF_RPC_TIMEOUT` (per-RPC seconds, default 30),
   `BRANCHBOX_PROOF_READY_TIMEOUT` (guest/host readiness window
   seconds, default 120 — cold guest-service image pull plus
   python startup).

## What a pass means

The client prints one short `BRANCHBOX-PROOF-RESULT ...` line
(verdict, failed legs, exact classified `guest_reason` /
`host_reason`, attempts, cleanup — no ids, no raw log text, no
secrets) followed by one `GUEST-HOST-PROOF {json}` line
(`BRANCHBOX_PROOF_QUIET=1` prints only the short line), and
exits 0 only when **every** leg is exactly `true`:

| Leg | Requirement |
|---|---|
| `guest_listed` | `branchbox-echo` is listed, and the hooks the cluster reports for it cover all three declared hooks (unreported hooks cannot be checked and are recorded as `guest_hooks: []`). |
| `host_listed` | `branchbox-whois` is listed, at `BRANCHBOX_HOST_AT` when the cluster reports an address (drift fails the leg). |
| `guest_echo` | The service is attached to a fresh machine (`branchbox-guest-host-proof`, config `{"proof": true}`) and its raw method `/branchbox.v1.Echo/Ping` answers the exact bytes `branchbox-pong:branchbox-ping` through Inside.Call. |
| `host_probe` | From inside that machine, a probe learns the machine's own source address toward the host service, asks `GET /whois?address=<own>`, and the reply must have `found: true`, echo that same address, and name **that machine's id** — `found: false`, another machine, or a mismatched echo all fail. |
| `cleanup` | The proof machine is stopped, removed, and a follow-up get no longer finds it. A leaked machine fails the whole run even if both services answered. |

Readiness lag is retried inside `BRANCHBOX_PROOF_READY_TIMEOUT`
(attempt counts are reported as `guest_attempts` / `host_attempts`),
but the final answer must still be exact — retrying never lowers
the bar. The echo and host-probe legs run independently: one
failing never skips the other. Every RPC is bounded by
`BRANCHBOX_PROOF_RPC_TIMEOUT`, machine create by the remaining
overall deadline (max 180s), and cleanup is always attempted.

Exit codes: `0` all legs passed; `1` a leg failed, raised, or timed
out (the JSON carries `failed_legs` and per-leg `errors`); `2` bad
mode or bad `BRANCHBOX_*` config (nothing was run). There is no
silent pass and no traceback-only failure: every client outcome is
the short line plus the JSON line.

## Failure handling

- **`machine_list` error "already exists"**: a previous run leaked
  its proof machine (its `cleanup` leg failed). Inspect and remove
  the machine named `branchbox-guest-host-proof` manually, then
  re-run. The verifier refuses to pile a second proof machine onto
  a leak, and never deletes a machine it did not create.
- **`guest_listed` / `host_listed` false**: the cluster config was
  not applied or the cluster was not restarted after editing
  `cluster.toml`; check `listed_guest` / `listed_host` in the JSON
  for what the cluster actually declares.
- **`guest_echo` false**: read `guest_reason` in the short line
  (exact classified startup stage+reason, e.g.
  `bind:cannot-bind`, `launcher:module-not-found:grpc`) and
  `diag` in the JSON (guest stage/reason/exit plus layout, socket
  and process booleans read back from inside the machine). No
  service-log reading is needed or wanted.
- **`host_probe` false**: read `host_reason` in the short line
  and `diag.host` in the JSON (the host `/diag` answer: stage,
  reason, bound port). `/whois` answers 503 JSON (`found: false`,
  classified `error`) until the runtime is up, then 400 (no
  address), 404 (wrong path), or 500 JSON when its worker lookup
  fails, so the reply body says which side broke.
- **`cleanup` false**: the machine id is in `ids.machine` and the
  network id in `ids.network`; remove both manually before
  re-running (see the leak case above).

Measured on boxd 26 Dec 2026 (virtax 0.1.21, `passed=false`):
guest/host listed, echo/probe failed because the stock image had
no repo/deps, the service command used a relative `python3`
(virtax init does not resolve it — use `/usr/local/bin/python3`),
1 GiB was too small for the service assets, and the proof machine
had no network attached. All four are fixed in the package: proof
Dockerfile, absolute interpreter path, 4 GiB machine, own network
attached as a create-time device and removed in cleanup. A re-run
exiting 0 is still required before claiming the live slot works.

## What this proof does not show

Hook *delivery* inside the guest (before-capture / after-wake
actually firing) is recorded by the guest contract but not observed
by the client — the client only verifies the declared hooks are
listed. Proving delivery needs a capture/wake cycle against the
attached machine and a way to read the guest's event log back; that
is a follow-up, not part of this package's pass claim.

## Unit tests (no cluster)

```sh
PYTHONPATH=src python3 -m unittest tests.test_guest_host_proof -v
```

Tests: the pure helpers (verdict, mode/address/listen parsing,
settings validation, whois responses, probe script, strict probe
reply parsing, retry deadline) and the full client verifier against
a fake client (happy path, each leg failing, cleanup failure
failing the run, leaked-machine refusal, config errors).

Hardening (26 Dec 2026): host service is threaded (a slow who_is
cannot block probes), guest event log retains config keys only
(never values), and the client RPC timeout is floored at 180s so
it cannot cut the machine-create watch stream mid-boot — the
exact failure class measured in the bug-hunt runs.

Worker-init diagnosis (26 Dec 2026, guest_echo/host_probe still
false on the last live run): the proof Dockerfile's build check
imported `virtax` from a src layout with no PYTHONPATH, so the
image as committed could not build at all — fixed with
`ENV PYTHONPATH=/opt/branchbox/src`, pinned grpcio/protobuf, and
a build check that also loads the proof script in guest/host
shape. The host service now retries binding its listen address
(the worker may start it before 10.64.0.10 is assigned, dying
EADDRNOTAVAIL), retrying the exact address only;
privileged-port PermissionError is diagnosed, not retried.
`who_is` and each echo attempt are time-bounded (10s / 15s) so a
still-starting service retries inside the readiness window
instead of hanging it, the in-machine probe prints a JSON error
envelope (connection refused / timed out verbatim), a failed leg
captures the machine log tail before cleanup deletes it, and the
guest runtime creates its socket parent directory. Live re-run
with a freshly built proof image is still required.

Connection-refused diagnosis (26 Dec 2026, both legs refused
while both services listed): neither the worker nor init changes
the program's root (docs.virtax.dev/setup/services, "Build the
image"). Host image files land in
`/var/lib/virtax/services/host/NAME/files` and run as a plain
process on the worker; guest files land in
`/virtax/services/NAME/` inside the machine. Only the command
path is taken inside the image's files -- every other absolute
path in argv resolves in the worker/machine root. The old recipe
`["/usr/local/bin/python3",
"/opt/branchbox/examples/guest_host_live_slot.py", ...]`
therefore started the image's python on a script path that does
not exist in that root: python exited immediately, init/worker
restarted it with backoff (up to 30s), and callers saw exactly
connection refused -- guest socket unanswered, host address RST
-- while listing legs stayed green. The slot environment also
holds PATH/variables only, so the image's ENV (PYTHONPATH,
LD_LIBRARY_PATH) never applied. Fix: `/branchbox-service`
(`examples/branchbox-service.sh`, image root, mode 755) locates
the service-files root (cwd, its own directory, the documented
absolute locations, then container root), exports the image's
`usr/local/lib` + site-packages + `opt/branchbox/src`, and execs
the image's python on the script under that root; a layout it
cannot find exits 127 with the reason on stderr (host log:
`/var/lib/virtax/services/host/branchbox-whois/log` on the
worker). The host bind also no longer falls back to 0.0.0.0:
the contract is listen at the service address and nowhere else,
and a wildcard bind would expose `/whois` on worker interfaces.
Live re-run must rebuild/push the current tag (`:8`, see
address-mismatch diagnosis below), apply it in `cluster.toml`,
and restart via `up` before the client leg.

Still-refused diagnosis (27 Dec 2026, launcher tag `:2` run): both
legs refused again. The first launcher fixed the script path but
left the library closure to the ambient root:
`LD_LIBRARY_PATH=usr/local/lib` covers libpython only, while the
stdlib extension modules and grpcio also need the image's
libssl/libcrypto/libexpat/libstdc++ from its multiarch lib dir --
and that dir cannot simply join `LD_LIBRARY_PATH`, because it
also holds the image's libc (Debian trixie, newer than the Ubuntu
nested worker's), which the ambient loader must never load. That
is exactly upstream's warning that the program loads its
libraries from the worker/machine and a static program is the
easy shape. Fix in tag `:3`: `/branchbox-service` canonicalises
the files root to an absolute path and execs the image's own
dynamic loader (`lib/<triplet>/ld-linux-*.so.*` under the root,
never the `lib64/` symlink, whose target may escape to the
ambient root) with `--library-path` over the image's
`usr/local/lib` + multiarch lib dirs, on the image's python and
script, with `PYTHONHOME=<root>/usr/local` pinned (under an
explicit loader `/proc/self/exe` is the loader, so prefix
detection cannot be trusted). The whole closure -- loader, libc,
libpython, extension deps, grpcio -- is then the image's, as
inside the container, with no chroot. No image loader present
(fake layout / static image) falls back to direct exec. The
launcher also prints one startup line (`mode/root/loader/python`)
to stderr, so the host log
(`/var/lib/virtax/services/host/branchbox-whois/log`) shows which
root and loader actually ran. Tag bumped `:2` -> `:3` on purpose:
the worker keeps a host service whose image/command/config match
its configuration, so reusing `:2` could keep the old process and
files and refuse identically. Live re-run must rebuild/push
the current tag (`:8`), apply it in `cluster.toml` for both
services and `BRANCHBOX_PROOF_IMAGE`, restart via `up`, then
run the client leg; if a leg still refuses, read the startup
line in the host log before changing anything else.

Missing-grpcio diagnosis (27 Dec 2026): a slot run reported the
grpcio dependency missing even though the proof image pip-installed
it into `usr/local/lib/python3.12/site-packages` and the image build
check imported `grpc` fine inside the container. The slot layout is
not the container: the launcher, not the image ENV, decides
PYTHONPATH there, so deps that live only in site-packages are one
layout surprise away from `ModuleNotFoundError: No module named
'grpc'` and both legs connection-refused. Fix in tag `:4`: the
Dockerfile installs `grpcio`/`protobuf` with
`pip install --target /opt/branchbox/vendor`, next to `src/` and
`examples/`; `/branchbox-service` puts
`<root>/opt/branchbox/vendor` on PYTHONPATH explicitly (site-packages
stays as a belt, never the only copy); the build check imports with
`python3 -S` (site module disabled) and asserts `grpc.__file__` and
`google.protobuf.__file__` are under `/opt/branchbox/vendor/`, so an
image whose deps are not vendored cannot build. The launcher startup
line now also prints `pythonpath=`, so the host log shows the exact
search path a refused leg ran with. Tag bumped `:3` -> `:4` on
purpose (worker keeps a matching host service). Superseded by
`:7` below; until a client leg exits 0 the live slot is still
not claimed.

Manifest-missing diagnosis (27 Dec 2026): a live run reached the
cluster with a proof-image tag whose manifest was missing in the
local registry, so there was nothing pullable under that name
and neither service leg could start. The old recipe was two
bare commands (`docker build`, `docker push`) with no check
that the registry serves the pushed tag -- and checking
`tags/list` (done on earlier runs) cannot prove a manifest
exists. Fix in tag `:5`: `examples/push_proof_image.sh` builds
one plain single-platform manifest (`--provenance=false
--sbom=false`, no attestation index for a small local registry
or the virtax puller to mis-resolve), pushes, then verifies
`GET /v2/<repo>/manifests/<tag>` returns 200 with a
`Docker-Content-Digest` (404 retried briefly for a registry
still committing, 401/403 reported as `manifest-auth`, never
as missing) and the tag appears in `tags/list`, printing one
`PROOF-IMAGE-RESULT ... manifest=ok digest=sha256:...` line.
Tag bumped `:4` -> `:5` on purpose: `:4` is the tag with the
missing manifest, and the worker keeps a matching host
service. Superseded by `:8` below; until a client leg exits 0
the live slot is still not claimed.

Address-mismatch diagnosis (27 Dec 2026): tag `:5` verified
`manifest=ok` -- through the operator tunnel address
(`localhost:5000`) -- while the cluster pulled the
guest-facing reference `10.0.2.15:5000/branchbox-proof:5` and
machine create failed `no such image`, both legs refused.
Verification endpoint and pull endpoint were different
addresses, and a registry bound to loopback inside the guest
serves the tunnel while refusing the cluster, so the green
manifest line proved nothing about the pull that mattered.
Fix in tag `:6`: one exact cluster-facing reference for push,
verification, `cluster.toml`, and `BRANCHBOX_PROOF_IMAGE`;
loopback registry references are rejected by the push script
and by the client leg (config error, exit 2); the push script
gains `--verify-only <cluster-facing-reference>` so the exact
reference the cluster will pull can be manifest-checked from
inside the guest before any restart. Tag bumped `:5` -> `:6`
on purpose (worker keeps a matching host service). Live
re-run: registry in the nested guest bound to `0.0.0.0:5000`,
push script run inside the guest for
`10.0.2.15:5000/branchbox-proof:8` (or `--verify-only` that
exact reference there) with `manifest=ok`, only then apply
`:8` in `cluster.toml` for both services and
`BRANCHBOX_PROOF_IMAGE`, restart via `up`, then run the
client leg; until that exits 0 the live slot is still not
claimed.

Blob-fetch + blind-reason diagnosis (27 Dec 2026): tag `:6`
verified `manifest=ok` yet the worker repeated
`GET manifests/6` without fetching any blob, so manifest
presence never proved the OCI puller could reach config/layers.
Fix in tag `:7`: buildx pushes directly with
`oci-mediatypes=true`, verification requires the served manifest
bytes to match `Docker-Content-Digest`, exactly one OCI image
manifest with OCI config/layer media types, the config blob
fetched whole with platform checked, and every layer
Range-fetched (`blobs=N`). Tag `:7` then measured on boxd:
`PUSH=0`, `VERIFY=0`, `blobs=11`, guest/host listed, but
`guest_echo` (no exact pong in 18 attempts) and `host_probe`
still failed, cleanup true. The exact startup reason never
reached the client: the guest diagnostic was raw machine-log
lines inside one long JSON line, and the host log lives on the
worker (`/var/lib/virtax/services/host/branchbox-whois/log`),
unreachable from the proof machine. Both legs refused is a
symptom, not a diagnosis, and re-running blind only repeats it.

Fix in tag `:8` -- in-band classified diagnosis, no raw logs:
the guest service writes a diag JSON (`mode/stage/reason/exit`,
sanitized tokens only) to `/tmp` inside the machine at
starting/serving/failed, and `/branchbox-service` no longer
`exec`s its child: it captures stderr, and on a nonzero exit
classifies the failure (module-not-found:<name>,
shared-library:<lib>, layout-not-found, permission-denied,
address-not-available, no-such-file:<basename>, exit-<code>,
...) into the same diag file plus one
`BRANCHBOX-SERVICE-RESULT` log line, exiting with the child's
code so init/worker restart is unchanged. The host service
binds HTTP first and answers `GET /diag` with stage+reason even
when the runtime import/init fails (`/whois` stays 503
`found=false`, never a fake pass); if the declared port itself
cannot be bound, it serves diag-only on port 8080 at the same
address, and if the host child dies before any endpoint exists
the launcher re-serves the classified reason via the
stdlib-only `diag-host` mode for a bounded TTL, then exits with
the child's code. On a failed leg the client runs one bounded
exec inside the proof machine that reads the guest diag file,
layout/socket/process booleans, and the host `/diag` answer
(declared port, then 8080), re-sanitizes everything client-side,
and prints the short line first, e.g.
`BRANCHBOX-PROOF-RESULT passed=false failed=guest_echo,host_probe guest_stage=failed guest_reason=launcher:module-not-found:grpc host_stage=failed host_reason=bind:permission-denied guest_attempts=18 host_attempts=56 cleanup=true`.
Machine log lines are classified to reason codes only
(`machine_log_reasons`); raw log text, config values, and
secrets never enter the result. Tag bumped `:7` -> `:8` on
purpose (worker keeps a matching host service; the diag
behaviour is in the image). Live re-run: push `:8` with the
exact cluster-facing reference and require
`manifest=ok ... blobs=N`, apply `:8` in `cluster.toml` for
both services and `BRANCHBOX_PROOF_IMAGE`, restart via `up`,
run the client leg, and capture only the
`BRANCHBOX-PROOF-RESULT` line plus exit code. Until that exits
0 the live slot is still not claimed -- but the next failure,
if any, names its exact startup stage and reason.
