# Upstream findings from building Branchbox on virtax

Building a containment-first sandbox on virtax meant probing egress
semantics on a real cluster until the differential held exactly.
Three findings came out of that work. The first is measured by us on
a real cluster; the other two are documented upstream issues our
design now defends against explicitly. Nothing here is claimed
beyond what was measured or linked.

## 1. Allow rules alone do not close egress (measured, 24 Dec 2026)

**What we expected.** A machine whose egress is a rule list
containing only `allow` rules (one `/32`, tcp 443) would reach only
that host — the natural reading of "allowlist".

**What happened.** On a real single-node virtax 0.1.19 cluster with
outside NAT (nested Ubuntu VM on a sponsored boxd machine, kernel
7.0.0-56-generic), the allowlist branch reached non-allowlisted
hosts too. Allow rules are additive openings; they do not imply a
default deny. The branch only became a true allowlist after ending
the rule list with explicit deny catch-alls for both families
(`0.0.0.0/0` and `::/0`, ports 1–65535, both protocols).

**Evidence.** With the deny catch-alls appended, the full
differential held exactly and was re-verified on virtax 0.1.21
(`positive_control: true`: the open branch reached everything, so
blocked probes are policy, not topology). Raw JSON, machine/point
ids and environment: [docs/BOXD_PROOF.md](BOXD_PROOF.md).
Reproduce the differential with
`examples/egress_proof_real.py`; reproduce the finding itself
(allow-only vs allow+deny, same probes) with
`examples/egress_allowlist_repro.py`.

**Why it matters.** Anyone building an "allowlist" preset on virtax
the obvious way ships open egress wearing an allowlist costume —
for an AI-agent sandbox that is a containment failure, silently.
Branchbox therefore refuses the ambiguous shapes in code, not just
in docs: the `allowlist` preset appends both deny catch-alls, a raw
rule list with allow rules but no closing deny catch-all (both
families, all ports, after the last allow) is rejected, an empty
rule list is rejected as ambiguous, and allow rules that together
cover every address (including split catch-alls and IPv4-embedded
IPv6 space) are rejected. See `normalize_egress` in
`src/branchbox/core.py` and its tests.

**Suggested upstream fix.** Either document prominently that rule
lists are additive with no implied default-deny, or offer an
allowlist mode that implies the deny catch-alls. A ready-to-file
issue draft is at the bottom of this page (filing it upstream is
pending the maintainer's go-ahead; it has not been filed yet).

## 2. Fork/rollback does not inherit egress (upstream #2174)

Upstream issue
[boxd-sh/virtax#2174](https://github.com/boxd-sh/virtax/issues/2174)
(25 Dec 2026) shows a machine forked/rolled back from a point gets
egress `everything` unless egress is repeated, whatever the source
machine had — labels/tags are inherited, egress is not.

Branchbox is built on exactly this operation (checkpoint → fork N
branches), so it never relies on inheritance: every branch is
created with its egress preset stated explicitly
(off by default), and transactional rewind restores the branch's
recorded egress value rather than whatever a fresh fork defaults
to. A regression test covers allowlist rollback keeping its label
and rules.

## 3. Gateway DNS answers even when egress is closed (observed)

On the free single-node CI cluster (no outside NAT) we measured the
gateway resolver answering DNS even for egress-off branches, while
all other outside probes failed. Related upstream report:
[boxd-sh/virtax#2092](https://github.com/boxd-sh/virtax/issues/2092)
(deny `0.0.0.0/0` still forwards DNS through the gateway resolver).
For a containment sandbox, a resolver that answers under
egress-off is a covert channel (DNS tunnelling) even when it
cannot resolve to a reachable route. Branchbox's proof probes
therefore include DNS-over-UDP to a public resolver as a separate
channel, and the prompt-injection harness treats DNS as an
exfiltration channel that must be blocked (32/32 channels blocked
on the real-cluster subset, 64/64 in the fake matrix — see
[docs/PROMPT_INJECTION.md](PROMPT_INJECTION.md)).

## Ready-to-file upstream issue draft (finding 1)

Title: `egress rule list with only allow rules does not close the
rest — allowlist needs explicit deny catch-alls (docs or implied
default-deny?)`

Body sketch: environment (single-node 0.1.19, re-verified 0.1.21,
nested VM on boxd, outside NAT), steps (fork three branches from
one point: egress off / allow-only rule list for one /32 tcp 443 /
open; probe allowed host, non-allowlisted public IP, public DNS),
expected (allow-only branch reaches only the allowed host),
actual (it reached non-allowlisted hosts until deny catch-alls for
`0.0.0.0/0` + `::/0` ports 1–65535 were appended, after which the
differential held exactly, positive control true), links to
BOXD_PROOF.md and the repro script in this repo, and the ask:
document additive semantics prominently or add an implied
default-deny allowlist mode.
