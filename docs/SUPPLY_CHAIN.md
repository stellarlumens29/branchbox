# Supply chain

What protects this repo's build/publish path today, what is only
prepared, and the exact owner steps to activate the rest. Nothing
here claims CI is green on the remote: at the time of writing the
push/PR CI workflow is **prepared, not active** (see Activation).

## In force on the remote now

- **Bounded dependencies.** `pyproject.toml` bounds the build
  backend (`setuptools>=68,<100`), runtime deps
  (`grpcio>=1.60,<2`, `protobuf>=4.25,<7`) and the dev extra on
  both sides; no unbounded install surface.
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
  (One operator diag file that predated its ignore rule was
  untracked when the checker first ran.)
- **Distribution contract.** `scripts/verify_dist.py` verifies a
  locally built wheel/sdist before any publish: required contents,
  METADATA name/version vs `pyproject.toml`, every RECORD hash,
  no operator state/secrets, no escaping or link members.
- **Offline checker.** `scripts/check_supply_chain.py` (stdlib,
  no network) enforces all of the above plus the prepared-workflow
  contract below, and is itself regression-tested
  (`tests/test_supply_chain.py`). A pass checks files, not GitHub.

## Prepared, NOT active yet

`docs/workflows/ci.yml` and `docs/workflows/publish-pypi.yml` are
the hardened workflows, test-validated in-repo. They are **not**
what GitHub runs today: the automation push token has no
`workflow` scope, so `.github/workflows/` on the remote still
holds the older files (no push/PR unit CI; publish not gated on
tests). The prepared copies are the source of truth and are ahead
of the maintainer's local workflow files (they add the
supply-chain checker and `verify_dist.py` steps); activate from
`docs/workflows/`, not from a local checkout.

Prepared contract, enforced by the checker:

- every action pinned to a full 40-hex commit SHA with a version
  comment (checkout v4.4.0, setup-python v5.6.0,
  pypi-publish v1.14.1); Dependabot proposes pin bumps;
- `persist-credentials: false` on every checkout;
- top-level `permissions: contents: read`; no `write-all`, no
  `pull_request_target`, no `secrets.` use, no pipe-to-shell;
- every `pip install` bounded on both sides; per-job timeouts;
- CI: unit matrix Python 3.10–3.13 + sdist/wheel job running
  `verify_dist.py`; both jobs run the supply-chain checker;
- publish: `publish` job `needs: test` (nothing publishes from a
  red suite), only that job holds `id-token: write` (PyPI Trusted
  Publishing, no stored PyPI token) and `environment: pypi`,
  release tag must equal the package version, and
  `verify_dist.py` runs on the built distributions pre-publish.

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
   jobs are green before claiming CI anywhere; optionally then
   enable branch protection requiring the `ci` checks.

## Known gaps (honest)

- CI/publish hardening is inactive until the steps above are done;
  until then the gate is the local suite + checker + verify_dist.
- No hash-pinned lockfile (`--require-hashes`): installs are
  version-bounded, not hash-pinned, so a compromised in-range
  release could still be picked up; Dependabot cooldown narrows
  but does not close that window.
- The publish job builds in the same job that holds
  `id-token: write` (splitting build/publish needs an artifact
  hand-off action pin we have not verified); the test gate,
  tag check and `verify_dist.py` run before publish.
- No build-provenance attestation step in the prepared workflow
  yet; PyPI Trusted Publishing provenance from the existing
  release path is separate from this.
- Single maintainer: CODEOWNERS routes review to one person, so
  it is a routing/audit aid, not a second pair of eyes.
