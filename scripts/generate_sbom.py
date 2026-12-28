#!/usr/bin/env python3
"""Deterministic CycloneDX SBOM for branchbox. Stdlib, offline.

Lists the package itself, the exact-pinned CI/build direct deps
(``requirements-ci.txt``), the runtime dependency bounds declared
in ``pyproject.toml``, and sha256 hashes of the bundled virtax
descriptor plus any distribution files passed as arguments.

Honest scope: this is an inventory of declared/pinned inputs, not
a resolved transitive-dependency graph and not a vulnerability
scan. Output is byte-deterministic for identical inputs (sorted
components, no timestamps, no host paths) so two runs diff clean.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _pinned(root: Path) -> list:
    pins = []
    for line in (root / "requirements-ci.txt").read_text(
            encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s;]+)", line)
        if not match:
            raise ValueError(f"requirements-ci.txt not exact-pinned: {line!r}")
        name = match.group(1).lower()
        if any(existing == name for existing, _ in pins):
            raise ValueError(
                f"requirements-ci.txt duplicate pin: {name}")
        pins.append((name, match.group(2)))
    return sorted(pins)


def _declared_bounds(root: Path) -> list:
    text = (root / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r"^dependencies = \[([^\]]+)\]", text, re.M)
    if not match:
        raise ValueError("pyproject.toml has no dependencies list")
    return sorted(re.findall(r'"([^"]+)"', match.group(1)))


def build_sbom(root: Path = ROOT, dist_files=()) -> dict:
    text = (root / "pyproject.toml").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"', text, re.M).group(1)
    components = []
    for name, pinned in _pinned(root):
        components.append({
            "type": "library", "name": name, "version": pinned,
            "purl": f"pkg:pypi/{name}@{pinned}",
            "properties": [{"name": "branchbox:pin-source",
                            "value": "requirements-ci.txt (exact)"}],
        })
    descriptor = root / "src" / "virtax" / "descriptor.bin"
    if descriptor.is_file():
        components.append({
            "type": "file", "name": "src/virtax/descriptor.bin",
            "hashes": [{"alg": "SHA-256", "content": _sha256(descriptor)}],
        })
    for item in sorted(str(p) for p in dist_files):
        path = Path(item)
        if not path.is_file():
            raise ValueError(f"distribution file not found: {item}")
        components.append({
            "type": "file", "name": path.name,
            "hashes": [{"alg": "SHA-256", "content": _sha256(path)}],
        })
    components.sort(key=lambda c: (c["type"], c["name"],
                                   c.get("version", "")))
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {
            "component": {
                "type": "library", "name": "branchbox",
                "version": version,
                "purl": f"pkg:pypi/branchbox@{version}",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "properties": [{
                    "name": "branchbox:runtime-bounds",
                    "value": "; ".join(_declared_bounds(root))}],
            },
            "properties": [{
                "name": "branchbox:sbom-scope",
                "value": "declared bounds + exact CI pins + file "
                         "hashes; not a resolved transitive graph, "
                         "not a vulnerability scan"}],
        },
        "components": components,
    }


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    out = None
    dist = []
    index = 0
    while index < len(args):
        if args[index] == "--out":
            if index + 1 >= len(args):
                print("sbom: --out needs a path", file=sys.stderr)
                print("SBOM-RESULT passed=false", file=sys.stderr)
                return 2
            out = Path(args[index + 1])
            index += 2
        elif args[index].startswith("--"):
            print(f"sbom: unknown flag {args[index]}", file=sys.stderr)
            print("SBOM-RESULT passed=false", file=sys.stderr)
            return 2
        else:
            dist.append(args[index])
            index += 1
    try:
        sbom = build_sbom(ROOT, dist)
    except (OSError, ValueError) as exc:
        print(f"sbom: {exc}", file=sys.stderr)
        print("SBOM-RESULT passed=false", file=sys.stderr)
        return 1
    payload = json.dumps(sbom, indent=2, sort_keys=True) + "\n"
    if out is not None:
        out.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    print(f"SBOM-RESULT passed=true components={len(sbom['components'])}",
          file=sys.stderr if out is None else sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
