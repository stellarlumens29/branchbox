# Prepared workflows — NOT active yet

`ci.yml` and `publish-pypi.yml` in this directory are the hardened
workflow files, and are the source of truth for activation: they
are ahead of the maintainer's local `.github/workflows/` copies
(exact-pinned installs from `requirements-ci.txt`, supply-chain
checker + `verify_dist.py` + SBOM steps, current action majors,
and a test → build(+provenance attestation) → publish split where
the pypi-environment job never checks out or builds). Activation
replaces the local files wholesale; superseded local lines are
not preserved. Full contract,
activation steps and known gaps: `docs/SUPPLY_CHAIN.md`. They are **not**
the workflows GitHub is running: the push token available to the
maintainer's automation has no `workflow` scope, so
`.github/workflows/` on the remote still holds the older files
(tag-pinned actions, live-workflow virtax default 0.1.16, no
push/PR unit CI, publish not gated on the test job).

Nothing here is claimed as active CI. Activation is one owner
action: copy these two files into `.github/workflows/` (and bump
the live workflows' virtax default 0.1.16 -> 0.1.21, the
re-verified release) with a credential that has workflow scope,
then confirm the first push/PR run is green. Until then the
judge-runnable gate is the local suite plus `branchbox doctor`
and `scripts/verify_dist.py`; tests validate these prepared
copies so they cannot rot silently while they wait.
