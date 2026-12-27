# Security policy

Branchbox is a containment layer: per-branch egress, transactional
checkpoint/rewind, hash-chained attestation, and a human review gate
in front of `keep`. A bug that silently widens egress, lets an
unreviewed branch be kept, or makes attestation verify a tampered
timeline is a security bug here, not a cosmetic one.

## Reporting

Please report suspected vulnerabilities privately through GitHub
Security Advisories for this repository ("Report a vulnerability"),
not in a public issue. Never include API keys, cluster credentials,
state files, or raw proof logs in a report — a minimal reproduction
against the in-memory fake (`virtax.testing.InMemoryControl`) or the
`branchbox --fake` CLI is enough for almost everything, and it keeps
your cluster out of the report entirely.

## Scope

In scope: the `branchbox` and `virtax` Python packages in `src/`,
the dashboard in `branchbox.server`, the CLI state handling, and the
proof packages in `examples/` (a proof that can report success
without its legs passing is in scope).

Known, documented limitations are not vulnerabilities: same-network
traffic is not egress-filtered (branches get isolated networks by
default; sharing one is explicit opt-in), an allowlist that includes
the attacker lets the attacker through (containment then rests on
diff + the human keep gate), rollback cannot undo side effects
already committed outside the sandbox, and upstream virtax findings
#2174 / #2092 are tracked in docs/UPSTREAM_FINDINGS.md.

## Supported versions

The latest published release on PyPI receives fixes. Dependency
floors exclude known-vulnerable ranges (grpcio >=1.86.1 for
CVE-2026-149818, protobuf >=6.33.5 for CVE-2026-0994; enforced by
`scripts/check_supply_chain.py`) and take effect on the next
release after 0.2.0. Egress and
review-gate behaviour is fail-closed by design: when in doubt the
code refuses (raw allow rules without deny catch-alls, unverified
branches, truncated review snapshots) rather than widening access.
