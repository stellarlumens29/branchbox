# Architecture spike — TS SDK surface map + Python design

> **Status update 1 Jan 2027 (supersedes stale status below):** guest/host PASS proof97 (passed=true, host_via=machine-list), Postgres fork 3/3 PASS proof131 (gate_3x=true), strict mechanical leg score 100 with host repo-code re-verify caveat. Canonical ledger: [LIVE_EVIDENCE.md](docs/LIVE_EVIDENCE.md) / [DOSSIER.md](docs/DOSSIER.md). Lines below are the dated record at time of writing.

Upstream checked 22 Dec 2026, commit 501444c (sparse: sdk/typescript,
sdk/rust, control/api/proto, installer). Text read only; no upstream code
was run, built or copied. Wire shapes below are from the proto files and
the TS SDK's public interfaces.

## Proto surface (control API)

22 proto files, 21 services, **155 RPCs**:
Access 14, Certificate 8, Cluster 13, Disk 12, Fs 8, Gateway 9,
GuestService 2, Host 10, HostService 2, Inside 7, Issuer 2, License 3,
Machine 21, Network 5, Point 7, Port 7, Range 2, RegistryCredential 5,
Secret 10, UsageReports 1, Zone 7.
Packages are per-service: `virtax.control.<service>`. Protos import
`virtax/machine/{machine,model}.proto`, `virtax/cluster/*.proto`,
`virtax/guest/init/proto`, `virtax/not_given.proto` — a sparse checkout for
codegen needs those roots too (generate_protos.py checks and says so).

## TypeScript SDK surface

`connect(options?)` -> Client with **22 namespaces**: network, image, disk,
machine, point, range, port, gateway, host, zone, issuer, certificate,
secret, registryCredential, guestService, hostService, access, node,
cluster, events, license, usageReports; plus `waitForReady(disk|point)` and
`close()`. **177 unique namespace methods** (machine 44, plus fs 11
under `machine.fs`; counted from the exported interfaces, overloads
and property-style methods deduped). Examples: access, efi, fork, fresh-machine,
guest-service, hibernate, host-service, ids, ingress, inside, operate,
rollback, template. ~37 test files.

Semantics worth mirroring (and mirrored):
- Auth/env: endpoint from option or `VIRTAX_API`, proof from apiKey/session
  or `VIRTAX_API_KEY`; missing endpoint fails immediately `invalid/no-api`.
- Endpoint: `https://name` -> TLS :443; bare name/address -> plaintext
  :7400, DNS-resolve all, follow cluster leader via Cluster.Nodes.
- Auth metadata: `authorization: Bearer <proof>`.
- Errors: `VirtaxError` with failure {class, code, message, fields};
  classes invalid/missing/conflict/exhausted/forbidden/unavailable;
  ~120 kebab codes (no-such-machine, point-failed, disk-in-use, ...);
  gRPC status + `grpc-status-details-bin` google.rpc.Status details.
- IDs: prefixed strings net_/dsk_/mch_/pnt_/prt_/hst_/gtw_/shk_/crt_/zon_/
  sto_/rgc_/key_, checked client-side (`not-an-id`).
- Waits: disk/point ready = the API's own Ready RPC (server waits);
  machine phase waits follow cluster events with a 3s guard re-read;
  `{wait:true}` variants answer Arrival (arrived/calledOff/overtaken).
- Conveniences are documented as multi-call: image.oci = FromImage+Ready,
  image.point = Point.Ready + Disk.Copy + Disk.Ready, network.members =
  Machine.List filtered, machine.remove(disks=) removes disks after.
- Testing: `virtax/testing` exports `fake` (handler-level gRPC fake that
  records calls+authorization) and `control` (a ~2100-line stateful fake
  control plane at the wire).

## Python design

Distribution `branchbox` (does not claim the official `virtax` PyPI name),
import packages `virtax` (SDK) + `branchbox` (app). Justification: judges
see a product, Python users get the familiar import, no namespace squatting.

Layers:
1. `transport` — dict-in/dict-out unary/server-stream/bidi, endpoint parsing
   and env/auth identical to TS. Real transport = dynamic protobuf from a
   generated descriptor set (no committed stubs, tracks protos). Sync
   `grpc` + async `grpc.aio`.
2. `convert`/`models`/`ids`/`errors` — wire conversion (described/matching
   wrappers, enum PREFIX_VALUE, egress rules, device oneofs, create-machine
   start oneof oci/efi/point), tolerant typed resources with `raw` kept.
3. `client`/`aclient` — namespaces mirroring TS names in snake_case.
4. `testing` — FakeTransport (handler registry + call log) and
   InMemoryControl (stateful core fake), mirroring `virtax/testing`.
5. `branchbox.core` — checkpoint/fork/run/meter/keep-winner/rollback on
   points, per-branch egress, local metering (labelled local, not billing).

## Coverage (honest, recounted 22 Dec after gap closure)

Denominator correction: the earlier "155/169 (92%)" used a wrong total.
Counting unique method names across the 22 exported TS namespace
interfaces (overloads deduped, property-style methods included) gives
**177**. Against that:

- **Sync client: 177/177 namespace methods present**, fake-tested.
  access 12, disk 11, zone 7, events 1, fs 11, gateway 9, image 3,
  range 2, port 7, host 10, license 3, machine 44, network 6, node 9,
  cluster 5, point 6, registryCredential 5, secret 11, guestService 2,
  hostService 2, issuer 2, certificate 8, usageReports 1.
  Plus pair/paired helpers beyond the Access interface, and client
  wait_for_ready/close.
- **Async client: 177/177 present** (same inventory script, method
  presence; behaviour fake-tested per area, not every method
  individually). Async block/net state lookups return a coroutine to
  await, because the sync device constructors keep their surface.
- **RPCs: 155/155** have InMemoryControl fake handlers (was 145/155:
  License 3, Machine Console/Moving, Inside Join/Tunnel/Call/
  Environment/Services now covered).
- Tests: 129 at that recount; the suite has since grown to
  **733 tests** (`PYTHONPATH=src python3 -m unittest discover
  -s tests`, 4 skip without grpcio). No cluster/network/credentials
  needed for the suite.

What landed in gap closure (22 Dec):
- license install/get/remove (`LicenseSeen`/`License` models; license
  text never echoed in errors).
- machine watch (Cluster.Events follow, refollow), moving
  (MoveProgress stream), console/spawn/join/connect/tunnel/service
  (Duplex/Process/GuestChannel in `streams.py`, sync thread-pumped +
  async), set_environment/set_env, add/configure/remove_service,
  add/remove_cpu/memory, net/block device-state lookups.
- fs.read_stream with TS cut-short check; read() rides it.
- Failure-details decoding: pure-Python google.rpc.Status/Any wire
  parser, detail type -> kebab/renamed code, by-reason table (149
  sentences) and known-code set (139) in parity with TS failures.ts,
  fields_of camelCase/secret-flatten/lacks/path, OutcomeUnknown /
  timed-out / cancelled / not-in-api / unmapped branches. Named detail
  fields need the descriptor pool; without it fields decode generically
  by field number (code still names itself).
- Leader following for bare endpoints via Cluster.Nodes: resolve-all,
  leader choice only when known/reachable, round-robin otherwise,
  UNAVAILABLE clears leader, NoLeader retry 200ms->1s up to 10s
  (unary + pre-first-item streams; bidi never retries). https://
  outside does not follow, as TS. Pure helpers unit-tested; the gRPC
  channel plumbing itself is **not** exercised here (grpcio/protobuf
  absent in this VM).
- Arrival waits: `arrival=True` on create/start/stop/restart/pause/
  resume/hibernate/wake/move returns Arrival (arrived/called_off/
  overtaken, TS judged logic incl. move undo/third-node). Legacy
  `wait=True` still returns the Machine and raises on
  called-off/overtaken (Branchbox compatibility; TS wait:true returns
  Arrival). Waits judge over watch() event states first, polling
  fallback when the stream ends; timeout is a Python-side bound.

Implemented since, with proof level stated:
- `sign_in()` / `asign_in()` (TS signIn) and guest/host service
  **runtimes** (`serve_guest_service`, `host_service_runtime` in
  virtax/runtime.py): unit-tested, including real unix-socket gRPC
  round trips against the bundled descriptor (Guest Configure/Hook +
  raw method; Hosted WhoIs/Call). NOT yet exercised inside a live
  guest/host service slot on a real cluster.
- Descriptor set bundled in wheel/sdist (Apache-2.0 protos, NOTICE
  attribution, upstream commit recorded); clean-venv wheel install +
  client construction verified 23 Dec 2026; published to PyPI as
  `branchbox` 0.2.0 on 26 Dec 2026 (Trusted Publishing + provenance).
  `scripts/verify_dist.py` re-verifies local wheel/sdist contents
  and RECORD hashes before any future publish.
- Real-cluster verification: sandbox/checkpoint/fork/diff/meter/
  keep/rollback plus the prompt-injection subset (4 fixtures ×
  off/allowlist, 8/8 contained, 32/32 channels blocked) on a free
  GitHub Actions single-node virtax 0.1.16: https://github.com/stellarlumens29/branchbox/actions/runs/51244923898
  Benchmarks from that run: checkpoint 0.189 s, fork-2 mean 0.180 s
  (0.162-0.189, n=8). Positive egress control NOT established there:
  no outside NAT in that cluster (egress=open reaches nothing
  outside; same-network traffic is not egress-filtered; gateway DNS
  answers even egress-off) -- all measured, see
  examples/prompt_injection_real.py docstring.

Still not proven:
- Guest/host runtimes inside live service slots: proof package
  ready, guest+host serving live, host_probe leg pending —
  probe v2 candidate enumeration awaiting live run, not
  claimed (docs/GUEST_HOST_PROOF.md). Live Postgres fork
  PASSED once 29 Dec 2026 on boxd 0.1.25
  (`passed=true lsn=0/1538970 cleanup=true`, not yet 3x
  consecutive; docs/POSTGRES_FORK_PROOF.md). eBPF nested-guest veth lane passed
  live twice 27 Dec 2026 on the pre-fragment-guard source;
  production-host loading and the current source sha are not
  claimed loaded.
- Events watch refollow and until() remain hybrid: until() polls;
  arrival waits fall back to polling when the events stream ends.
- InMemoryControl simplifications: phases flip instantly, move settles
  instantly (no arriving/go-back window unless seeded), exec echoes
  typed bytes, console/tunnel/call echo, license accepts any
  `virtax-lic1_` text. It is a test double, not a cluster.

## Remaining work, prioritised

1. Guest/host host_probe leg (probe v2) + Postgres fork 3x
   consecutive, on a real cluster (positive egress control itself was
   established later on boxd, virtax 0.1.19 re-verified 0.1.21 —
   docs/BOXD_PROOF.md); a live-LLM injection run for susceptibility
   numbers. Bug-hunt v3 cases await a real-cluster rerun.
2. CI is active and green on the remote (unit workflow created via
   the web UI 28 Dec 2026; prepared copies stay in `docs/workflows/`
   as the reviewed source). Cut the next PyPI release from the
   hardened tree when the maintainer approves a publish.
3. License/watch/spawn smoke against a real cluster; until() push
   instead of poll.
