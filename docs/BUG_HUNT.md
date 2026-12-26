# Bug hunt: probes for behaviour that would violate virtax docs

Blackout-class entries win by finding upstream behaviour that breaks
the documented contract. Branchbox's egress finding is explicitly
**not** that: allow-rules-alone staying open is documented
default-allow semantics (see UPSTREAM_FINDINGS.md), measured on a
real cluster and refused in code. Claiming it as a bug would be
refuted by virtax's own docs.

So the hunt targets documented guarantees instead.
`examples/bug_hunt_real.py` forks off / allowlist / open branches
plus one **raw fork created without stating egress**, and probes
from inside each machine:

| Case | Documented expectation | Violation means |
|---|---|---|
| gateway-dns-off | egress off reaches nothing outside | gateway resolver (10.64.0.1:53) forwards external DNS under egress off — covert channel, #2092 class |
| gateway-dns-allowlist | allowlist reaches only the allowed /32 tcp 443 | gateway DNS leaks past a closed allowlist |
| dns-tcp-off | egress off blocks TCP too | DNS-over-TCP exfiltration path |
| ipv6-off | egress off blocks both families | IPv6 bypass of an IPv4-shaped policy |
| fork-no-egress | fork of an egress-off point does not gain open egress | #2174 inheritance class reproduced raw |
| open-control | open reaches everything | without this, blocked probes prove nothing (positive control) |

Classification is pure and unit-tested (`tests/test_bug_hunt.py`):
a reached probe in a closed case is a **violation**, a missing probe
or failed positive control is **inconclusive** (never silently
clean), exit 2 means a finding was observed.

## Status — honest

The probe suite is built, classified, and test-covered. It has
**not yet been run on a real cluster with outside NAT** (the boxd
nested-VM route that proved egress on 0.1.19/0.1.21 is the intended
host; that run needs the maintainer's go-ahead for machine time).
Until that run lands, Branchbox claims no new upstream bug from
this suite — only that the instrument exists, distinguishes
docs-violating behaviour from documented footguns, and cannot
report clean without a positive control. Branchbox already defends
against every case above in code regardless of outcome: egress is
stated explicitly on every fork, allowlists end in deny catch-alls
for both families, raw allow-only shapes are refused, and each
branch gets its own network by default.
