"""Reproduce the allowlist finding in docs/UPSTREAM_FINDINGS.md.

Measured on a real virtax cluster (0.1.19, re-verified 0.1.21): an
egress rule list containing only allow rules does NOT close the
rest — virtax egress is documented default-allow ("traffic no rule
matches leaves"), so this is a footgun, not an upstream bug. The
branch reached non-allowlisted hosts until explicit deny
catch-alls (0.0.0.0/0 and ::/0, ports 1-65535) were appended.

This script shows the two rule shapes and that Branchbox refuses
the dangerous one in code. For the live differential on a real
cluster with outside NAT, run examples/egress_proof_real.py.

    PYTHONPATH=src python3 examples/egress_allowlist_repro.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from branchbox import normalize_egress  # noqa: E402

ALLOWED = "203.0.113.10/32"


def main() -> int:
    allow_only = [{"action": "allow", "to": ALLOWED, "ports": [443]}]
    print("allow-only rule list (measured: does NOT close egress):")
    print(" ", json.dumps(allow_only))
    try:
        normalize_egress(allow_only)
    except ValueError as exc:
        print("Branchbox refuses it:", exc)
    else:
        print("ERROR: allow-only list was accepted")
        return 1
    label, rules = normalize_egress("allowlist", allow=[(ALLOWED, [443])])
    print(f"\nBranchbox {label} preset (measured: differential held):")
    for rule in rules:
        print(" ", json.dumps(rule))
    print("\nLive proof: PYTHONPATH=src python3 "
          "examples/egress_proof_real.py  (needs VIRTAX_API + key)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
