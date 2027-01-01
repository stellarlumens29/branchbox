# Supply chain

> **Status update 1 Jan 2027 (supersedes stale status below):** guest/host PASS proof97 (passed=true, host_via=machine-list), Postgres fork 3/3 PASS proof131 (gate_3x=true), strict mechanical leg score 100 with host repo-code re-verify caveat. Canonical ledger: [LIVE_EVIDENCE.md](LIVE_EVIDENCE.md) / [DOSSIER.md](DOSSIER.md). Lines below are the dated record at time of writing.

What protects this repo's build/publish path today, what is only
prepared, and the exact owner steps to activate the rest. Nothing
here claims CI is green on the remote: at the time of writing the
push/PR CI workflow is **prepared, not active** (see Activation).

## In force on the remote now

- **Security floors on runtime deps.** `pyproject.toml` requires
  `grpcio>=1.86.1,<2` and `protobuf>=6.33.5,<7` (dev extra
  `grpcio-tools>=1.86.1,<2`; build backend `setuptools>=68,<100`).
  The floors exclude known-vulnerable ranges: grpcio
  1.84.0–1.84.4 / 1.85.0–1.85.4 / 1.86.0 (CVE-2026-149818,
  AsyncIO server, fixed in 1.86.1) and protobuf 6.x below 6.33.5
  (CVE-2026-0994). The checker below fails if a floor edit
  re-admits them. Note the published 0.2.0 wheel still carries
  the older bounds; the floors take effect on the next release.
- **Exact CI pins.** `requirements-ci.txt` exact-pins the direct
  CI/build deps (`grpcio==1.86.1`, `protobuf==6.33.6`,
  `build==1.2.2`); prepared workflows and the guest/host proof
  image install only from exact pins. This is version pinning,
  not hash pinning (see Known gaps).
- **Dependabot** (`.github/dependabot.yml`): `github-actions` and
  `pip`, weekly, grouped, max 5 open PRs per ecosystem, 7-day
  cooldown before a new release is proposed.
- **CODEOWNERS** routes every path, and the sensitive surfaces
  (`/.github/`, `/pyproject.toml`, `/scripts/`, `/docs/workflows/`,
  core modules) explicitly, through the maintainer.
- **No secret/state files tracked.** `.gitignore` covers `.env*`,
  `*.pem`/`*.key`/`*.p12`/`*.pfx`, `.pypirc`, `id_rsa*`,
  `credentials*.json`, `cluster.toml`, `.virtax-state/`,
  `branchbox-state*.json` and diag output; the checker below
  fails if any such file (or secret-shaped content) is tracked.
- **Distribution contract.** `scripts/verify_dist.py` verifies a
  locally built wheel/sdist before any publish: required contents,
  METADATA name/version vs `pyproject.toml`, every RECORD hash,
  no operator state/secrets, no escaping or link members.
- **SBOM.** `scripts/generate_sbom.py` emits a deterministic
  CycloneDX 1.5 inventory (declared runtime bounds, exact CI
  pins, sha256 of the bundled descriptor and of any dist files
  passed in). It is not a resolved transitive graph and not a
  vulnerability scan; the file says so in its own metadata.
- **Offline checker.** `scripts/check_supply_chain.py` (stdlib,
  no network) enforces all of the above plus the prepared-workflow
  contract below, and is itself regression-tested
  (`tests/test_supply_chain.py`, `tests/test_maximize_round3.py`).
  A pass checks files, not GitHub.

## Prepared, NOT active yet

`docs/workflows/ci.yml` and `docs/workflows/publish-pypi.yml` are
the hardened workflows, test-validated in-repo. They are **not**
what GitHub runs today: the automation push token has no
`workflow` scope, so `.github/workflows/` on the remote still
holds the older files (no push/PR unit CI; publish not gated on
tests). The prepared copies are the source of truth and are ahead
of the maintainer's local workflow files; activate from
`docs/workflows/`, not from a local checkout.

Prepared contract, enforced by the checker:

- every action pinned to a full 40-hex commit SHA with a version
  comment (checkout v7.0.1, setup-python v7.1.0,
  upload-artifact v7.0.2, download-artifact v8.0.2,
  attest-build-provenance v4.2.2, pypi-publish v1.14.1);
  Dependabot proposes pin bumps. Pins were resolved from public
  release records on 27 Dec 2026 and must be re-verified on the
  first activated run (see Activation step 4);
- `persist-credentials: false` on every checkout;
- top-level `permissions: contents: read`; no `write-all`, no
  `pull_request_target`, no `secrets.` use, no pipe-to-shell;
- every `pip install` is `-r requirements-ci.txt` (exact pins);
  per-job timeouts; builds set a fixed `SOURCE_DATE_EPOCH` so
  archive timestamps are reproducible;
- CI: unit matrix Python 3.10–3.13 + sdist/wheel job running
  `verify_dist.py` and generating the SBOM; both jobs run the
  supply-chain checker;
- publish is split **test → build → publish**: the build job
  (gated on tests, release tag must equal the package version)
  builds, verifies, SBOMs and attests build provenance — it
  holds `id-token: write` + `attestations: write` for the
  attestation only and has no `pypi` environment, so it cannot
  publish. The publish job holds the only `environment: pypi`
  and does not check out, install, or build: it downloads the
  attested artifact and uploads via Trusted Publishing (no
  stored PyPI token).

## Activation (owner, one time, web UI)

1. On github.com open `stellarlumens29/branchbox` →
   **Add file → Create new file**, name it
   `.github/workflows/ci.yml`, paste the exact contents of
   `docs/workflows/ci.yml`, commit to `main`.
2. Open `.github/workflows/publish-pypi.yml` in the web editor,
   replace its contents with `docs/workflows/publish-pypi.yml`,
   commit to `main`. (In the same pass, bump the live workflows'
   virtax default 0.1.16 → 0.1.21; see `docs/workflows/README.md`.)
3. Confirm **Settings → Environments → `pypi`** exists and PyPI's
   Trusted Publisher for `branchbox` names this repo, workflow
   `publish-pypi.yml`, environment `pypi`.
4. Watch the first push/PR run under **Actions** and confirm both
   jobs are green before claiming CI anywhere — this is also the
   first live verification of the new action pins and the
   artifact hand-off; optionally then enable branch protection
   requiring the `ci` checks.

## Known gaps (honest)

- CI/publish hardening is inactive until the steps above are done;
  until then the gate is the local suite + checker + verify_dist.
  This caps the supply-chain score no matter how good the
  prepared files are.
- No hash-pinned lockfile (`--require-hashes`): CI installs are
  exact-version pinned for direct deps, but transitive deps
  (e.g. typing-extensions via grpcio) and the build-isolation
  setuptools download are still resolver-chosen within bounds,
  and end-user installs resolve the pyproject ranges. A
  compromised in-range release could still be picked up;
  Dependabot cooldown narrows but does not close that window.
- The proof image base (`python:3.12-slim`) is a mutable tag, not
  a digest pin; its Python deps are exact-pinned.
- protobuf is capped `<7`: 7.37.x is current upstream but the
  bundled descriptor has not been verified against the 7.x
  runtime here, so the cap stays until that check runs.
- Single maintainer: CODEOWNERS routes review to one person, so
  it is a routing/audit aid, not a second pair of eyes.
