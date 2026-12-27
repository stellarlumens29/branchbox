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
        for token in re.findall(r'"([^"]+)"', match.group(1)):
            dep = DEP_BOUND.match(f'"{token}"')
            if not dep or not _bounded(dep.group(2)):
                errors.append(
                    f"{name}: pip install not bounded both sides: "
                    f"{token}")
    jobs_section = text.split("\njobs:", 1)[-1]
    jobs = len(re.findall(r"^  \w[\w-]*:$", jobs_section, re.M))
    timeouts = jobs_section.count("timeout-minutes:")
    if timeouts < jobs:
        errors.append(f"{name}: {jobs} job(s), {timeouts} timeout(s)")
    return errors


def check_publish_gate(text: str) -> list:
    errors = []
    if not re.search(r"^  publish:\n(?:.*\n)*?\s+needs: test$",
                     text, re.M):
        errors.append("publish-pypi.yml: publish job not gated on test")
    if text.count("id-token: write") != 1:
        errors.append(
            "publish-pypi.yml: id-token: write must appear exactly "
            "once (publish job only)")
    if text.count("environment: pypi") != 1:
        errors.append(
            "publish-pypi.yml: environment: pypi must appear once")
    publish_at = text.find("\n  publish:")
    if publish_at >= 0 and "id-token: write" in text[:publish_at]:
        errors.append(
            "publish-pypi.yml: id-token granted before publish job")
    if "verify_dist.py" not in text:
        errors.append(
            "publish-pypi.yml: distributions not verified pre-publish")
    if "check_supply_chain.py" not in text:
        errors.append(
            "publish-pypi.yml: supply-chain checker not run pre-publish")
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
            data = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:8192]:
            continue  # binary (descriptor.bin); name checks above apply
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
    if publish:
        errors += check_workflow(
            "docs/workflows/publish-pypi.yml", publish)
        errors += check_publish_gate(publish)
    disclosure = read("docs/workflows/README.md")
    if disclosure and "NOT active" not in disclosure:
        errors.append(
            "docs/workflows/README.md: pending-activation disclosure "
            "missing -- prepared CI must not read as active CI")
    dependabot = read(".github/dependabot.yml")
    if dependabot:
        errors += check_dependabot(dependabot)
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
