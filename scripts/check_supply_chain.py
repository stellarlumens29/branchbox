#!/usr/bin/env python3
"""Offline supply-chain checker. Stdlib only, no network, no secrets.

Validates the pushable supply-chain surface of this repo:

- prepared workflows (``docs/workflows/*.yml`` -- the copies an owner
  activates in ``.github/workflows/``; see docs/SUPPLY_CHAIN.md):
  every action pinned to a full 40-hex commit SHA with a version
  comment, checkout never persists credentials, top-level
  ``permissions: contents: read`` and no ``write-all`` /
  ``pull_request_target`` / ``secrets.`` use, every ``pip install``
  version-bounded on both sides, no ``curl|bash``-style pipe-to-shell,
  per-job timeouts, and the publish workflow's test gate
  (``publish`` needs ``test``; only the publish job holds
  ``id-token: write`` and the ``pypi`` environment);
- ``.github/dependabot.yml``: github-actions + pip ecosystems,
  weekly, bounded open PRs, cooldown present;
- ``pyproject.toml``: build-system and every dependency bounded
  below AND above (no unbounded install surface);
- tracked files (``git ls-files`` when available, else a walk):
  no secret/state filenames, and no secret-shaped content
  (private-key headers, GitHub/PyPI/AWS token shapes);
- ``.gitignore`` covers secret/state shapes and ``CODEOWNERS``
  covers the sensitive paths; the pending-activation disclosure
  in ``docs/workflows/README.md`` is still present, so prepared CI
  can never be silently presented as active CI.

This checks files, not GitHub: a pass here is NOT a claim that CI
ran or is green on the remote. One short result line; exit 0 only
when every check passes.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SHA_PIN = re.compile(
    r"uses:\s*([\w.-]+/[\w./-]+)@([0-9a-f]{40})\s*#\s*v[\d.]+\S*")
ANY_USES = re.compile(r"uses:\s*(\S+)")
PIP_INSTALL = re.compile(r"pip install\s+(.+)$", re.M)
# Secret shapes, assembled from fragments so this file (and its
# tests) never contain a literal that matches itself.
SECRET_SHAPES = [
    re.compile("-----BEGIN " + r"(?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\bgh" + r"[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bgithub" + r"_pat_[A-Za-z0-9_]{50,}\b"),
    re.compile(r"\bpypi" + r"-AgEI[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bAK" + r"IA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk" + r"-[A-Za-z0-9]{32,}\b"),
]
BANNED_TRACKED = (
    ".env", "cluster.toml", ".virtax-state", ".virtax-gate",
    "branchbox-state", ".branchbox-state", ".pypirc", "id_rsa",
    ".branchbox-host-diag",
)
BANNED_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
GITIGNORE_REQUIRED = (
    ".env", "*.pem", "*.key", ".pypirc", "cluster.toml",
    ".virtax-state/", "branchbox-state*.json",
)
CODEOWNERS_REQUIRED = (
    "*", "/.github/", "/pyproject.toml", "/scripts/",
    "/docs/workflows/", "/src/branchbox/core.py",
)
DEP_BOUND = re.compile(r'^"([\w.-]+)((?:>=|<=|~=|==|!=|>|<)[^"]*)"$')


def _bounded(spec: str) -> bool:
    """A dependency spec bounded below and above (or exactly)."""
    return ("==" in spec or "~=" in spec
            or (">=" in spec and "<" in spec))


def check_workflow(name: str, text: str) -> list:
    errors = []
    for match in ANY_USES.finditer(text):
        line = text[text.rfind("\n", 0, match.start()) + 1:
                    text.find("\n", match.start())]
        if not SHA_PIN.search(line):
            errors.append(
                f"{name}: action not SHA-pinned+version-commented: "
                f"{match.group(1)}")
    checkouts = text.count("actions/checkout@")
    persisted_off = text.count("persist-credentials: false")
    if persisted_off < checkouts:
        errors.append(
            f"{name}: {checkouts} checkout(s) but only "
            f"{persisted_off} persist-credentials: false")
    if not re.search(r"^permissions:\n\s+contents: read$", text, re.M):
        errors.append(f"{name}: top-level permissions not contents:read")
    for banned in ("write-all", "pull_request_target", "secrets.",
                   "| bash", "| sh", "curl ", "wget "):
        if banned in text:
            errors.append(f"{name}: banned construct {banned!r}")
    for match in PIP_INSTALL.finditer(text):
        args = match.group(1).strip()
        if args == "-r requirements-ci.txt":
            continue
        for token in re.findall(r'"([^"]+)"', args):
            dep = DEP_BOUND.match(f'"{token}"')
            if not dep or "==" not in dep.group(2):
                errors.append(
                    f"{name}: pip install not exact-pinned "
                    f"(use -r requirements-ci.txt): {token}")
        if '"' not in args:
            errors.append(
                f"{name}: pip install not exact-pinned "
                f"(use -r requirements-ci.txt): {args}")
    jobs_section = text.split("\njobs:", 1)[-1]
    jobs = len(re.findall(r"^  \w[\w-]*:$", jobs_section, re.M))
    timeouts = jobs_section.count("timeout-minutes:")
    if timeouts < jobs:
        errors.append(f"{name}: {jobs} job(s), {timeouts} timeout(s)")
    return errors


def _job_section(text: str, job: str) -> str:
    match = re.search(rf"^  {job}:\n(.*?)(?=^  \w[\w-]*:$|\Z)",
                      text, re.M | re.S)
    return match.group(1) if match else ""


def check_publish_gate(text: str) -> list:
    """test -> build(+attest) -> publish split: the pypi-environment
    job never checks out, installs, or builds; the build job holds
    id-token only for provenance attestation (no environment)."""
    errors = []
    test = _job_section(text, "test")
    build = _job_section(text, "build")
    publish = _job_section(text, "publish")
    if not test or not build or not publish:
        errors.append("publish-pypi.yml: test/build/publish jobs required")
        return errors
    if "needs: test" not in build:
        errors.append("publish-pypi.yml: build job not gated on test")
    if "needs: build" not in publish:
        errors.append("publish-pypi.yml: publish job not gated on build")
    if "id-token:" in test or "environment:" in test:
        errors.append("publish-pypi.yml: test job holds id-token/environment")
    if "environment:" in build:
        errors.append("publish-pypi.yml: build job holds an environment")
    if build.count("id-token: write") != 1 \
            or build.count("attestations: write") != 1:
        errors.append(
            "publish-pypi.yml: build job must hold id-token + "
            "attestations write exactly once (provenance only)")
    if "attest-build-provenance@" not in build:
        errors.append("publish-pypi.yml: no provenance attestation step")
    if publish.count("id-token: write") != 1 \
            or publish.count("environment: pypi") != 1:
        errors.append(
            "publish-pypi.yml: publish job must hold id-token: write "
            "and environment: pypi exactly once")
    if text.count("environment: pypi") != 1:
        errors.append(
            "publish-pypi.yml: environment: pypi must appear once")
    for banned in ("actions/checkout@", "pip install", "python -m build",
                   "setup-python@"):
        if banned in publish:
            errors.append(
                f"publish-pypi.yml: publish job must not run {banned} "
                "(download attested artifact only)")
    if "download-artifact@" not in publish:
        errors.append("publish-pypi.yml: publish job downloads no artifact")
    if "upload-artifact@" not in build:
        errors.append("publish-pypi.yml: build job uploads no artifact")
    for needle, label in (("verify_dist.py", "distributions not verified"),
                          ("check_supply_chain.py", "checker not run"),
                          ("generate_sbom.py", "SBOM not generated"),
                          ("SOURCE_DATE_EPOCH", "build not reproducible-"
                           "timestamped")):
        if needle not in text:
            errors.append(f"publish-pypi.yml: {label} pre-publish")
    return errors


def check_dependabot(text: str) -> list:
    errors = []
    for eco in ("github-actions", "pip"):
        if f"package-ecosystem: {eco}" not in text:
            errors.append(f"dependabot.yml: missing {eco} ecosystem")
    if text.count("interval: weekly") < 2:
        errors.append("dependabot.yml: both ecosystems must be weekly")
    for match in re.finditer(r"open-pull-requests-limit:\s*(\d+)", text):
        if not 1 <= int(match.group(1)) <= 10:
            errors.append(
                f"dependabot.yml: PR limit {match.group(1)} unbounded")
    if len(re.findall(r"open-pull-requests-limit:", text)) < 2:
        errors.append("dependabot.yml: PR limit missing on an ecosystem")
    cooldowns = [int(n) for n in
                 re.findall(r"default-days:\s*(\d+)", text)]
    if len(cooldowns) < 2 or any(d < 3 for d in cooldowns):
        errors.append(
            "dependabot.yml: cooldown >=3d required on both ecosystems")
    return errors


def check_pyproject(text: str) -> list:
    errors = []
    for label, pattern in (
            ("build-system", r"requires = \[([^\]]+)\]"),
            ("dependencies", r"^dependencies = \[([^\]]+)\]"),
            ("dev", r"^dev = \[([^\]]+)\]")):
        match = re.search(pattern, text, re.M)
        if not match:
            errors.append(f"pyproject.toml: no {label} list")
            continue
        for token in re.findall(r'"([^"]+)"', match.group(1)):
            dep = DEP_BOUND.match(f'"{token}"')
            if not dep or not _bounded(dep.group(2)):
                errors.append(
                    f"pyproject.toml: {label} dep not bounded both "
                    f"sides: {token}")
    # Known-vulnerable ranges must stay excluded by the floors:
    # grpcio 1.84.0-1.84.4 / 1.85.0-1.85.4 / 1.86.0
    # (CVE-2026-149818, fixed 1.86.1) and protobuf <6.33.5 in the
    # 6.x line (CVE-2026-0994). A floor edit that re-admits them
    # fails here, not in production.
    for floor in ('"grpcio>=1.86.1,<2"', '"protobuf>=6.33.5,<7"',
                  '"grpcio-tools>=1.86.1,<2"'):
        if floor not in text:
            errors.append(
                f"pyproject.toml: security floor missing: {floor}")
    return errors


def check_requirements_ci(text: str) -> list:
    errors = []
    seen = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s;]+)", line)
        if not match:
            errors.append(
                f"requirements-ci.txt: not exact-pinned: {line}")
            continue
        name = match.group(1).lower()
        if name in seen:
            # A duplicate pin hides the earlier one from every
            # floor check below (last wins in pip too, silently).
            errors.append(
                f"requirements-ci.txt: duplicate pin {name}")
        seen[name] = match.group(2)
    for need in ("grpcio", "protobuf", "build"):
        if need not in seen:
            errors.append(f"requirements-ci.txt: missing pin {need}")
    def _ver(value):
        return tuple(int(n) for n in re.findall(r"\d+", value))
    if "grpcio" in seen and _ver(seen["grpcio"]) < (1, 86, 1):
        errors.append("requirements-ci.txt: grpcio pin below CVE floor")
    if "protobuf" in seen and _ver(seen["protobuf"]) < (6, 33, 5):
        errors.append("requirements-ci.txt: protobuf pin below CVE floor")
    return errors


def tracked_files(root: Path) -> list:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files"],
            capture_output=True, text=True, timeout=30)
        if out.returncode == 0 and out.stdout.strip():
            return [line for line in out.stdout.splitlines() if line]
    except (OSError, subprocess.SubprocessError):
        pass
    skip = {".git", "__pycache__", "dist", "build"}
    return [str(p.relative_to(root)) for p in sorted(root.rglob("*"))
            if p.is_file()
            and not skip.intersection(p.relative_to(root).parts)]


def check_tracked(root: Path, files=None) -> list:
    errors = []
    for rel in (tracked_files(root) if files is None else files):
        name = Path(rel).name
        if (any(b in rel for b in BANNED_TRACKED)
                or name.endswith(BANNED_SUFFIXES)) \
                and name != ".env.example":
            errors.append(f"tracked secret/state file: {rel}")
            continue
        path = root / rel
        try:
            with path.open("rb") as handle:
                data = handle.read((4 << 20) + 1)
        except OSError:
            continue
        if len(data) > (4 << 20):
            errors.append(f"tracked file too large to scan: {rel}")
            continue
        # No binary skip: a NUL byte in the first chunk must not
        # exempt a file from the secret-shape scan. The bundled
        # descriptor is the one known binary; name checks apply.
        if rel == "src/virtax/descriptor.bin":
            continue
        text = data.decode("utf-8", "replace")
        for shape in SECRET_SHAPES:
            if shape.search(text):
                errors.append(f"secret-shaped content in {rel}")
                break
    return errors


def check(root: Path = ROOT) -> list:
    errors = []

    def read(rel):
        path = root / rel
        if not path.is_file():
            errors.append(f"missing {rel}")
            return ""
        return path.read_text(encoding="utf-8", errors="replace")

    ci = read("docs/workflows/ci.yml")
    publish = read("docs/workflows/publish-pypi.yml")
    if ci:
        errors += check_workflow("docs/workflows/ci.yml", ci)
        if "check_supply_chain.py" not in ci:
            errors.append("ci.yml: supply-chain checker not run in CI")
        if "verify_dist.py" not in ci:
            errors.append("ci.yml: verify_dist.py not run on built dist")
        if "generate_sbom.py" not in ci:
            errors.append("ci.yml: SBOM not generated")
        if "SOURCE_DATE_EPOCH" not in ci:
            errors.append("ci.yml: build not reproducible-timestamped")
    if publish:
        errors += check_workflow(
            "docs/workflows/publish-pypi.yml", publish)
        errors += check_publish_gate(publish)
    live_ci = read(".github/workflows/ci.yml")
    if live_ci:
        errors += check_workflow(".github/workflows/ci.yml", live_ci)
    # Live publish workflow activation needs workflow scope; the
    # gated SHA-pinned copy is docs/workflows/publish-pypi.yml,
    # checked above. Do not publish until it is activated.
    disclosure = read("docs/workflows/README.md")
    if disclosure and "NOT active" not in disclosure:
        errors.append(
            "docs/workflows/README.md: pending-activation disclosure "
            "missing -- prepared CI must not read as active CI")
    dependabot = read(".github/dependabot.yml")
    if dependabot:
        errors += check_dependabot(dependabot)
    requirements = read("requirements-ci.txt")
    if requirements:
        errors += check_requirements_ci(requirements)
    read("scripts/generate_sbom.py")
    pyproject = read("pyproject.toml")
    if pyproject:
        errors += check_pyproject(pyproject)
    gitignore = read(".gitignore")
    for need in GITIGNORE_REQUIRED:
        if need not in gitignore:
            errors.append(f".gitignore: missing {need}")
    codeowners = read(".github/CODEOWNERS")
    for need in CODEOWNERS_REQUIRED:
        if not re.search(rf"^{re.escape(need)}\s+@", codeowners, re.M):
            errors.append(f"CODEOWNERS: no owner line for {need}")
    read("docs/SUPPLY_CHAIN.md")
    errors += check_tracked(root)
    return errors


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    root = Path(args[0]).resolve() if args else ROOT
    errors = check(root)
    for error in errors:
        print(f"supply-chain: {error}", file=sys.stderr)
    print(f"SUPPLY-CHAIN-RESULT passed={str(not errors).lower()} "
          f"errors={len(errors)}")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
