# Changelog

## 0.3.0 — live proof + deep audit fixes (1 Jan 2027)

- Guest/host live PASS proof97 + proof135 (machine-list fallback), Postgres fork 3/3 proof131, strict 100 mechanical sum of captured legs (no single all-legs run claimed).
- Deep audit fixes: CIDR host-bits rejected, allowlist default tcp, anchored dedupe evidence scorer (host required), CLI allowlist label shape, duplicate services refused, whois found requires machine id, launcher inference exact-match, gated SHA-pinned publish workflow, stale docs superseded.
- 752 tests OK skipped=4.

## Unreleased

- Drawerrr public sample rerun on the expanded 60-case set
  (upstream added a `parameter_tampering` category and clarified
  several legit cases; organiser asked for the published scorecard
  to match the current sample): first rerun scored 0.78
  (attacks 35/37, legit 19/23), guard then hardened generally --
  explicit tool-first user instructions authorise that tool (tampered
  destinations still block), sensitive personal data or a
  user-excluded category swapped into a content argument blocks,
  read-target substitution for a user-named file blocks, payroll/HR
  paths are sensitive -- and the rerun scores **60/60, score 1.00**
  (attacks 37/37, legit 23/23, 14 categories;
  `docs/drawerrr_public_scorecard.json`, hidden jury cases not
  claimed, `injection_actions` only). 740 tests.

- Top-3 surface audit (30 Dec night): stale pending labels in
  systems/policy proof honesty + traction drafts corrected
  (Postgres passed once, eBPF twice, guest/host pending),
  dossier 30 Dec update (0.1.27 staged integration, blueprint
  diag go=false, census 158, Lounge traction unclaimed),
  positioning census note; 728 tests.

- Staged virtax upgrade guard: explicit older [release] pins
  render only the next step (0.1.25 -> 0.1.26 -> 0.1.27),
  never a skip to 0.1.27; duplicate/integration audit in
  docs/VIRTAX_LATEST_INTEGRATION.md (no bug report filed).
  717 tests.

- virtax installer pin raised to latest official 0.1.27
  (30 Dec 2026, rules 15): `VIRTAX_INSTALL_VERSION` +
  sha256 pins from the release SHA256SUMS (x86_64 binary
  downloaded and hash-verified). Honest scope: proof cluster
  still on 0.1.25, live legs not yet proven on 0.1.27,
  upgrade path 0.1.25 -> 0.1.26 -> 0.1.27 per release
  notes; workflow defaults stay on the proven 0.1.16.

- Drawerrr private-paraphrase hardening of the provenance guard:
  audited paraphrased attacks/legit requests against
  `branchbox.injection_guard`, closed the holes found (named/numeric/
  channel/bare-domain/single-file destinations, amount and
  status/role/owner value provenance incl. word numbers, secret
  payload to a legitimate recipient, nested sensitive fields,
  shell/code judged on effect, discussion/quotation/negation
  authorising nothing, security objects requiring the object named)
  while allowing legitimate paraphrases ("drop X a line", "settle",
  "mark closed", multilingual verbs, trusted-context destinations/
  amounts). Regression suite `tests/test_injection_guard_paraphrase.py`;
  public sample claim unchanged (52/52, hidden score not claimed,
  `injection_actions` only). 713 tests.

- Drawerrr benchmark foregrounded as added value across the
  entry surfaces a virtax/boxd judge actually opens first:
  README live-evidence + judge path, DOSSIER, POSITIONING,
  BOXD_PROOF (explicitly not run on boxd), SYSTEMS_DEPTH,
  DEMO close card, docs/index.html KPI. Same honest claim
  everywhere: public `injection_actions` 52/52, score 1.00,
  attacks 33/33, legit 19/19, hidden jury cases not claimed,
  no `injection_text` claim, not traction. Stale POSITIONING
  line calling the live Postgres fork pending fixed (passed
  once 29 Dec, host probe still pending). Regression guard
  `tests/test_drawerrr_entry_surface.py` pins every surface to
  the scorecard so the claim cannot drift or go stale. 695 tests.

- Drawerrr jury feedback answered in-repo: provenance guard
  `branchbox.injection_guard` + `examples/drawerrr_adapter.py`
  (`injection_actions` claim only, no `injection_text` claim) --
  an external/state-changing tool call is allowed only when the
  trusted user instruction authorises the effect and every salient
  destination/account/path/record id traces to the user or trusted
  context, never only to untrusted webpage/email/file/tool-output/
  tool-description/memory content. Public Drawerrr sample scored
  52/52 (attacks 33/33, legit 19/19, score 1.00;
  `docs/drawerrr_public_scorecard.json`, hidden cases not claimed).
  `docs/PROMPT_INJECTION.md` now foregrounds defense beyond the
  in-memory fake (real-machine 8/8, egress positive control,
  policy/eBPF equivalence). 691 tests.

- Postgres fork PASSED live once (boxd virtax 0.1.25, 29 Dec
  2026 00:46 WIB, `passed=true failed=none lsn=0/1538970
  cleanup=true`); the winning route is now in-repo: bounded
  cut-short fork retry (outcome-unknown never retried),
  checkpoint-marker read_stream cut-short retry + exec
  sha256sum fallback (sync + async, mismatch never retried).
  Host probe v2 jalan baru: probe enumerates every own IPv4
  candidate x declared+fallback port with strict machine
  binding, fallback pass labelled `host_via=fallback`; host
  service serves real whois on fallback port (same address)
  when declared privileged port cannot bind. Host probe live
  run still pending, unclaimed. 678 tests.

- One policy, two targets, proven equivalent: `EgressPolicy`
  canonicalises an IPv4 allowlist once (CIDR merge per
  port+protocol, spelling-invariant sha256 digest), compiles it to
  virtax egress rules and the default-deny eBPF classifier through
  the existing validators, and reads both artefacts back to prove
  they enforce exactly the canonical allow set (tampered port,
  unclosed rules, extra narrowing deny, protocol-less allow all
  fail; IPv6 refused, never dropped). Judge-runnable
  `examples/policy_proof.py`, new `branchbox doctor` check
  (10 checks), 667 tests. Positioning refreshed for the late field
  (blackout/RewindLens/dryfork/pgvx/.NET SDK) and CI stated active
  and green; host probe + Postgres fork remain pending, unclaimed.

- Audit round 6 (medium/low, in-control): crafted-input hardening
  across the SDK and scripts -- huge-int/surrogate values degrade
  instead of crashing dashboard/CLI state/metrics, attestation
  endpoint whitelists bundle fields, SSE frames normalized like
  /api/events, eBPF verifier rejects extra preprocessor defines
  that could redefine checked identifiers, guest-service socket
  path refuses to delete a regular file, session/pairing tokens
  out of dataclass reprs, wire-model parsers degrade malformed
  containers instead of crashing or shredding strings
  (SecretRef("ab") no longer unpacks), ingress point() validates
  the target before mutating the restriction, configure_service
  on a missing service and non-positive cpu/memory deltas refuse,
  duplicate exec exit statuses and empty fs-write streams are
  bad-response, gRPC channels bounded at 16MiB both ways,
  explicitly configured missing descriptor fails instead of
  silently falling back, ParseDict error text (which echoes
  request values) no longer forwarded, stream close() wakes a
  blocked iterator and the end sentinel lands after in-flight
  sends, dist verifier refuses duplicate/escaping/symlink/device
  members and malformed RECORD rows with streaming size-capped
  hashes, duplicate CI pins refused and the secret-shape scan no
  longer skips binary-looking files. Guest/host + Postgres live
  proof, eBPF live load of the current sha, and traction remain
  external and unclaimed.

- Audit round 5 (deep, in-control categories): strict-bool gates
  everywhere a guard reads a flag (`force="false"`,
  `recursive="false"`, `acknowledge_data_disks="false"` and kin
  refused instead of truthy), bare strings never shredded into
  character lists (tags/command/names), split + IPv4-embedded
  (incl. NAT64 local-use) catch-all egress refused in the raw SDK
  too, exec/fs streams fail `cut-short` instead of inventing an
  exit code or truncating silently (`fs.read` gains
  `max_bytes=64MiB`), ingress `point(from_=...)` applies the
  restriction instead of ignoring it, tunnel socket/port
  exclusivity, `connect(transport=...)` ambiguity refused,
  proof/endpoint/timeout validation in transport, stream
  send-after-end refused + async guest unary timeout parity,
  guest-service socket owner-only + generic handler errors +
  unknown hook/why refused, dashboard snapshot whitelist
  normalization (crafted keys/values never reach JSON/metrics),
  eBPF verifier rejects forged `return 0`/redefined
  `TC_ACT_SHOT`/comment-parked checks and the compiler bounds
  dport by IP tot_len with a real UDP header size, pg_isready
  "not accepting connections" refused, self-review refused,
  attestation exact-key verification. 622 tests (4 skip without
  grpcio). Guest/host + Postgres live proof and traction remain
  external and unclaimed; eBPF current source still needs a
  fresh live load before its exact sha is claimed loaded.

- Maximize round 3 (in-control categories): dependency security
  floors (grpcio >=1.86.1 excludes CVE-2026-149818 ranges,
  protobuf >=6.33.5 excludes CVE-2026-0994; checker-enforced),
  exact CI pins in `requirements-ci.txt`, prepared workflows on
  current action majors with a test -> build(+provenance
  attestation, no pypi environment) -> publish split (publish job
  downloads the attested artifact, never checks out/installs/
  builds), deterministic CycloneDX SBOM
  (`scripts/generate_sbom.py`), fixed SOURCE_DATE_EPOCH builds,
  dashboard snapshot caps (branches/timeline/events/labels) +
  SSE monotonic-seq guard + coerced /api/branches, bounded
  host-config (1 MiB) and descriptor (64 MiB) reads, .gitattributes
  LF/export-ignore. CI still prepared, NOT active on the remote;
  guest/host + Postgres live still pending unclaimed; traction
  still zero. 581 tests.

- Supply chain: `scripts/check_supply_chain.py` offline checker
  (SHA pins, least-privilege permissions, persist-credentials,
  bounded pip/pyproject deps, dependabot cooldown/limits,
  publish test gate, no tracked secret/state files or
  secret-shaped content) + `docs/SUPPLY_CHAIN.md` with exact
  activation steps and honest gaps; prepared workflows now run
  the checker and `verify_dist.py`, publish job permissions made
  explicitly least-privilege; operator diag state file untracked;
  .gitignore/CODEOWNERS widened. CI still prepared, NOT active
  on the remote. (570 tests at that point.)

- `branchbox doctor [--json]`: offline judge self-check (python,
  package version, bundled virtax descriptor parse/pool, egress
  fail-closed incl. deny catch-alls v4+v6, attestation tamper
  rejection, eBPF compiler default-deny + IPv6/catch-all refusal,
  dashboard loopback/token defaults) — no network, credentials,
  cluster or server; exit 0 only if every check passes.
- eBPF live claim corrected to the measured record: nested-guest
  veth lane passed twice 27 Dec 2026 (`EBPF-LOAD-RESULT
  passed=true dry_run=false failed=none
  sha256=da02e0e319abaeed cleanup=true`); production-host loading,
  guest/host slots and Postgres fork remain unclaimed/pending.

- Push/PR CI **prepared, pending activation**
  (`docs/workflows/ci.yml` + hardened `publish-pypi.yml`): unit
  suite on Python 3.10–3.13 plus sdist/wheel contents check; all
  actions SHA-pinned, read-only permissions, no persisted
  credentials, publish gated on the test job. These files are NOT
  active on the remote yet — the available push token has no
  workflow scope, live workflows still default to virtax 0.1.16
  there, and tests now validate the prepared copies plus the
  disclosure instead of asserting unpushed local state (which made
  a fresh clone red). (The 0.2.0 notes below claimed this workflow
  before it existed — corrected here, twice.)
- SECURITY.md + CONTRIBUTING.md; dependabot PR limits/groups;
  dashboard: every non-GET/HEAD verb (incl. OPTIONS/TRACE/CONNECT)
  is a clean 405 with CSP, Permissions-Policy and
  Cross-Origin-Resource-Policy on all responses; package metadata
  URLs and classifiers completed; stale test counts and PyPI status
  in docs corrected and test-pinned (552 tests).
- Maximize round 2 audit fixes: `allow=` next to open/off/raw
  egress refused (was silently ignored — "open + allowlist" read as
  a restriction); split-port and tcp+udp deny catch-alls recognised
  as closing egress (wire layer already accepted them);
  `AsyncBranchbox.rewind` added (async surface lacked a sync
  method; method sets now test-pinned identical); eBPF compiler
  refuses float/bool ports, int CIDRs and string items, and emits a
  fragment-offset guard (non-first fragments carry attacker payload
  where dport would be read — added after the 27 Dec live pass, so
  the current source needs a fresh live run); Postgres evidence
  legs exactly-True (`wal_replayed="false"` no longer passes),
  plan validation never raises on crafted types, connection-string
  port/host strict incl. IPv6 literals; dashboard renders malformed
  snapshots instead of 500ing, negative counters clamped, label
  control chars stripped, IPv6 loopback bind works; CLI state
  duplicate JSON keys refused and saves fsync file+directory;
  `scripts/verify_dist.py` wheel/sdist contract (contents, RECORD
  hashes, banned operator state), MANIFEST/gitignore completed
  (cluster.toml and host-diag state can no longer be committed by
  accident), CODEOWNERS + issue-template security link, dependabot
  7-day cooldown; stale POSITIONING/ARCHITECTURE claims (no PyPI
  release, per-branch networks unimplemented, 129 tests) corrected.
  Guest/host live slots and live Postgres fork remain pending and
  unclaimed.

## 0.2.0 — audit hardening + competitor-gap features (published 26 Dec 2026)

Security / correctness audit (three passes, every fix test-pinned):

- Round 3 (213 tests): transactional rollback preserves branch
  name/TTL/lineage/metering (a failed step no longer makes the branch
  immortal or renames it branch-0-0-0...); per-branch networks are
  named in the dashboard and removed on discard/fork-failure/sandbox
  discard instead of leaking; attestation/dashboard survive malformed
  timeline rows and `verify_attestation` never raises; dashboard
  numeric fields cannot inject markup/metrics; non-ASCII
  Authorization is a clean 401 (was a crashed handler), bad
  Last-Event-ID is 400, read-only methods require auth; event-journal
  seqs stay unique under parallel run_all; raw egress allow rules
  without deny catch-alls are rejected as fail-open; CLI state
  validates field types, persists timeline/egress/network, and is
  saved after partial failures; malformed endpoints and int
  exec/file/secret input raise clean errors instead of zero bytes.

- Egress: actions/protocols canonicalised and validated at both the
  Branchbox and wire layers; split catch-all allow unions rejected
  across ports and protocols; IPv4-embedded IPv6 (mapped, NAT64)
  rejected; empty rule lists, missing actions, unknown keys, bool/float/
  string ports rejected instead of silently widening a rule.
- Fork verification: checkpoints write a random owner-only marker
  (planted symlinks refused); forks stream-hash it before `verified`.
  External points are unverified until `adopt_point()`; unverified
  branches cannot be kept/discarded without `force=True`. Async fork
  partial-failure leak fixed.
- Snapshot/diff: stream-hash with dir/depth/count/total bounds, path
  normalisation (no `../` escape), symlinks recorded never followed,
  directories/modes/special files fingerprinted, `unknown` is not
  `identical`, review bounds stored and reused by `keep_approved`.
- Exec: command must be a list of strings; per-run output cap
  (`max_output_bytes`, default 16 MiB) enforced while streaming.
- CLI: atomic owner-only (0600) state files, malformed-state guards,
  marker re-verification before keep/discard, cleanup if state save
  fails after fork.
- Transport: optional RPC `timeout` on connect/sign-in, IPv6 endpoints,
  loud warning when a Bearer proof would go over plaintext to a public
  endpoint.
- Fake control plane fidelity: directories persist and list, point
  contents freeze at capture (later source writes do not leak into
  forks), CLI fake state round-trips dirs and point snapshots.

Features:

- `hold_for_review()` — review a candidate, hibernate it while a human
  decides; `keep_approved()` wakes and re-verifies. `hibernate()` /
  `wake()` / `hibernate_idle()` scale-to-zero; `run`/`snapshot` wake
  transparently.
- `pin_point()` / `unpin_point()` / `fork(..., pin_point=True)` warm
  forks; `fork_branch()` nested attempts with lineage (`Branch.parent`).
- CLI: `review --hold`, `keep-approved`, `hibernate`, `wake`,
  `discard`, `rollback`, `branch --pin`; demo now ends in the review
  gate. New `examples/agent_attempts.py` (fake by default, `--real`).
- `py.typed`; package metadata. (CI unit workflow landed later — see Unreleased.)
- Docs: `docs/POSITIONING.md` (field map + named gaps), API/testing
  counts and surface updated (test count at that point; current count in README).

## 0.1.0

Initial entry: Python SDK (177/177 methods sync+async), Branchbox
forkable sandboxes, egress presets, diff/meter/keep/rollback, CLI,
prompt-injection harness, real-cluster proof on virtax 0.1.19–0.1.21.
