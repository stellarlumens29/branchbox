# PyPI publish — branchbox 0.2.0 (free, no card)

Status: **published** — `pip install branchbox` (0.2.0) is live on
PyPI via Trusted Publishing with provenance (26 Dec 2026). The audit
below is the pre-publish evidence, kept as the record; the route
sections are the runbook for the next release. PyPI is free; no card
is required. Never re-upload the same version.

## Audit evidence (26 Dec 2026)

- Name `branchbox`: no distribution on PyPI (`pip download branchbox`
  -> "No matching distribution found"), so the name is claimable.
- Tests: 216 ran, OK (skipped=4).
- Secret scan over src/examples/docs/README/pyproject: clean.
- Wheel `branchbox-0.2.0-py3-none-any.whl` (150,067 B, sha256
  7f06b9fe9273840c66fe493142e5b9b446beb7d59d8b69e80b1ca54abdee2cb9):
  27 files, includes `virtax/descriptor.bin`, LICENSE, NOTICE;
  no env/secret/credential files.
- sdist `branchbox-0.2.0.tar.gz` (242,057 B, sha256
  0d095c1607ff62c9861255ee01457ac09be023f19d26e0fab3524ea4a81b71df).
- `twine check` PASSED for both artifacts.
- Clean-venv install of the wheel: `import virtax, branchbox` OK,
  `branchbox --help` OK.

## Route A (recommended): Trusted Publishing, no token stored

1. Owner creates a free PyPI account (email + password + 2FA; this
   step is the owner's alone).
2. On PyPI: Account settings -> Publishing -> Add a pending publisher:
   project name `branchbox`, owner `stellarlumens29`, repository
   `branchbox`, workflow `publish-pypi.yml`, environment `pypi`.
3. Add `.github/workflows/publish-pypi.yml` (source kept in the
   workspace gate-upload folder; the repo token has no workflow
   scope, so this file goes in via the GitHub web UI):

The live workflow is `.github/workflows/publish-pypi.yml`: a
test job (full suite, no id-token) gates a publish job
(environment `pypi`, `id-token: write`) that builds with a
bounded `build` and publishes via the SHA-pinned PyPA action
with `use-canonical-image: true`. All actions are pinned by
full commit SHA; Dependabot proposes pin updates weekly.

4. Dispatch the workflow once; PyPI creates the project and the
   pending publisher becomes a normal trusted publisher.
5. Verify: `pip install branchbox` in a clean venv, import check,
   then update README install section.

## Route B: API token upload

Owner creates a PyPI API token (account-scoped for the first upload),
stores it in the secure vault (never in chat/repo), then:

```sh
twine upload dist/branchbox-0.2.0*
```

with `TWINE_USERNAME=__token__`. Rotate to a project-scoped token
after the first upload.

## Notes

- Version 0.2.0 is already bumped in pyproject; do not re-upload the
  same version after a successful publish (PyPI rejects duplicates).
- Publishing is irreversible for that version's files; yank is the
  only remedy, so publish only the audited artifacts above.
