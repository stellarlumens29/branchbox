#!/usr/bin/env python3
"""Build the descriptor set the dynamic transport loads.

Usage:
  pip install 'grpcio-tools>=1.86.1,<2'
  python scripts/generate_protos.py --virtax ~/path/to/virtax-checkout

The virtax checkout must contain these proto roots (sparse checkout is fine):
  control/api/proto  machine/proto  cluster/proto  guest/init/proto
Output: src/virtax/descriptor.bin. The generated descriptor set IS
committed and bundled in the wheel/sdist so installing the package needs
no manual generate step; regenerate it per virtax release and update
NOTICE with the upstream commit. The .proto files it is generated from
are Apache-2.0 (the "edge" part of boxd-sh/virtax per its REUSE.toml:
sdk/**, control/api/**, cluster/proto/**, guest/init/proto/**, machine/**),
so bundling the generated descriptor with attribution is licence-clean.

One upstream quirk is patched in a temp copy (checkout untouched):
`rpc Totals(...) returns (Totals)` in control/cluster.proto shadows the
Totals message with the method name, which protoc rejects; the return type
is qualified to `.virtax.control.cluster.Totals`. The patch is generic:
any `rpc Name(...) returns (Name)` gets its return type fully qualified.
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOTS = ["control/api/proto", "machine/proto", "cluster/proto",
         "guest/init/proto"]


def patched_control_root(repo: Path, tmp: Path) -> Path:
    src = repo / "control/api/proto"
    dst = tmp / "control-proto"
    shutil.copytree(src, dst)
    for proto in dst.rglob("*.proto"):
        text = proto.read_text()
        pkg = re.search(r"^package\s+([\w.]+);", text, re.M)
        if not pkg:
            continue
        fixed = re.sub(
            r"(rpc\s+(\w+)\s*\([^)]*\)\s*returns\s*\(\s*(?:stream\s+)?)\2(\s*\))",
            rf"\g<1>.{pkg.group(1)}.\2\3", text)
        if fixed != text:
            proto.write_text(fixed)
            print(f"patched rpc/message name shadow in {proto.name}")
    return dst


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--virtax", required=True, help="path to virtax checkout")
    ap.add_argument("--out", default=str(
        Path(__file__).resolve().parents[1] / "src/virtax/descriptor.bin"))
    args = ap.parse_args()
    repo = Path(args.virtax).expanduser().resolve()
    missing = [r for r in ROOTS if not (repo / r).is_dir()]
    if missing:
        print(f"missing proto roots in {repo}: {missing}\n"
              "sparse-checkout them first, e.g.:\n"
              "  git sparse-checkout add " + " ".join(missing),
              file=sys.stderr)
        return 2
    protos = sorted(
        str(p.relative_to(repo / "control/api/proto"))
        for p in (repo / "control/api/proto").rglob("*.proto"))
    # Runtime services the control protos do not import: the guest-service
    # contract init calls (virtax.init.Guest) and the worker socket a host
    # service talks to (virtax.cluster.Hosted).
    protos += ["virtax/init/guest.proto", "virtax/cluster/hosted.proto"]
    with tempfile.TemporaryDirectory() as tmp:
        control = patched_control_root(repo, Path(tmp))
        cmd = [sys.executable, "-m", "grpc_tools.protoc",
               f"-I{control}",
               *[f"-I{repo / r}" for r in ROOTS[1:]],
               f"--descriptor_set_out={args.out}",
               "--include_imports", *protos]
        print("+", " ".join(cmd))
        return subprocess.call(cmd)


if __name__ == "__main__":
    raise SystemExit(main())
