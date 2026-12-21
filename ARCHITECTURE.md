# Architecture spike — TS SDK surface map + Python design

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
`close()`. ~169 unique namespace methods (machine alone 43 incl. fs 11
under `machine.fs`). Examples: access, efi, fork, fresh-machine,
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

## Coverage (honest, counted 22 Dec)

Sync client implemented, fake-tested:
network 6/6, disk 11/11, point 6/6, image 3/3, machine 26/43, fs 10/11
= **62/80 core methods (78%)**, **62/169 of the full TS surface (37%)**.
RPCs touched: Network 5/5, Disk 12/12, Point 7/7, Machine 19/21,
Inside 2/7, Fs 8/8 = **53/155 (34%)**.
Async client: core subset (~35 methods), same request building.
Not implemented: the other 16 namespaces, machine watch/moving/console/
spawn/join/connect/tunnel/service/env conveniences, fs.read_stream,
events-based until (polling fallback, documented), leader following,
grpc-status-details-bin failure-field decoding (class+message only),
Arrival semantics for wait variants (until() raises timed-out instead).

## Remaining work, prioritised for 12 days

1. **Server gate (day 1-2, blocks everything real):** prove free virtax
   single-node (GitHub Actions ubuntu-26.04 KVM route) or get organizer
   server; then generate descriptor.bin from full proto roots and run
   examples/fresh_machine.py + fork.py against the real cluster.
2. Failure-details decoding (google.rpc.Status -> code/fields) + codes table
   parity test vs TS errors.ts. (day 2-3)
3. Streaming processes: spawn/join/connect/tunnel/console/logs follow,
   fs.read_stream/write streaming. (day 3-5)
4. Ingress namespaces port/host/range/zone/gateway + secret/registry —
   Branchbox needs ports for demo URLs. (day 5-7)
5. Branchbox hardening: async fan-out run_all, diff of branch filesystems,
   TTL cleanup, egress presets, metering from usageReports when available.
   (day 7-9)
6. Remaining namespaces access/node/cluster/events/license/usage/services
   as time allows; leader following; Arrival waits. (day 9-10)
7. README/examples polish, demo video <=3min on real cluster, register +
   hand in early (re-hand-in allowed). (day 10-12)
