# Upstream findings from building Branchbox on virtax

Building a containment-first sandbox on virtax meant probing egress
semantics on a real cluster until the differential held exactly.
Three findings came out of that work. The first is a documented
default-allow footgun we measured on a real cluster and now refuse
in code — explicitly not an upstream bug. The other two are
documented upstream issues our design defends against explicitly.
Nothing here is claimed beyond what was measured or linked.

## 1. Allow rules alone do not close egress — documented default-allow footgun, refused in code (measured, 24 Dec 2026)

**What we expected.** A machine whose egress is a rule list
containing only `allow` rules (one `/32`, tcp 443) would reach only
that host — the natural reading of "allowlist".

**What happened.** On a real single-node virtax 0.1.19 cluster with
outside NAT (nested Ubuntu VM on a sponsored boxd machine, kernel
7.0.0-56-generic), the allowlist branch reached non-allowlisted
hosts too. Allow rules are additive openings; they do not imply a
default deny. That is the documented contract, not a bug: the
virtax docs state "Traffic no rule matches leaves"
(https://docs.virtax.dev/internals/machine-network) and the Rust
SDK's `Egress::Rules` doc says rules are tried in order, the first
match decides, and "what none matches may leave"
(https://docs.rs/virtax/latest/virtax/enum.Egress.html). We had
built the obvious allowlist shape without reading that sentence
into the design; the measurement below is what caught it. The
branch only became a true allowlist after ending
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

**Suggested upstream improvement (not a bug report).** The
semantics are documented, but they sit in an internals page and an
SDK enum doc — exactly where an allowlist builder is least likely
to meet them before shipping the unclosed shape. Promoting the
default-allow sentence (and the deny-catch-all pattern) to wherever
egress rules are introduced, or offering an allowlist mode/helper
that implies the catch-alls, would close the footgun. A
ready-to-file draft framed that way is at the bottom of this page
(filing it upstream is pending the maintainer's go-ahead; it has
not been filed yet).

## 2. Fork/rollback does not inherit egress (upstream #2174)

Upstream issue
[boxd-sh/virtax#2174](https://github.com/boxd-sh/virtax/issues/2174)
(25 Dec 2026) shows a machine forked/rolled back from a point gets
egress `everything` unless egress is repeated, whatever the source
machine had — labels/tags are inherited, egress is not.
Maintainer (laurci, 25 Dec 2026) confirmed: "the cluster does as
written", guides/examples were mended, and whether an unstated net
should inherit the point's egress is a default change still being
weighed. The fork guide (updated 26 Dec 2026) now states it under
"Watch out for": "A net's egress is not taken over. The new
machine's nets let everything out, whatever the source machine's
let out, unless you give their egress again"
(https://docs.virtax.dev/build/fork). Verified 26 Dec 2026: a
bug-hunt positive here is a known duplicate of #2174 / documented
default, not a new bug, and must not be filed as one.

Branchbox is built on exactly this operation (checkpoint → fork N
branches), so it never relies on inheritance: every branch is
created with its egress preset stated explicitly
(off by default), and transactional rewind restores the branch's
recorded egress value rather than whatever a fresh fork defaults
to. A regression test covers allowlist rollback keeping its label
and rules.

## 3. Gateway DNS forwards under rule sets — known upstream #2092, fix after 0.1.21

Verified against live docs + issue 26 Dec 2026. The internals page
(https://docs.virtax.dev/internals/machine-network, Names table)
states: outside names from a net whose egress is `none` get
`NXDOMAIN`; any other name is sent to the cluster's
`name_servers`. So a gateway reply under egress-off is the
documented local NXDOMAIN, not forwarding — a probe must parse
rcode/ancount (rcode 0 + answers = forwarded) or it manufactures
a finding. Our bug-hunt probe was fixed to do exactly that.

[boxd-sh/virtax#2092](https://github.com/boxd-sh/virtax/issues/2092)
is the real gap: under a rule set (deny `0.0.0.0/0` alone or at the
end of an allowlist) the gateway resolver still forwards external
UDP/TCP DNS, a covert exfiltration channel. Maintainer (laurci,
25 Dec 2026) confirmed it, said it has been so since 0.1.11, and
the fix (resolver only asks a name server the net's rules would
let the machine reach; otherwise NXDOMAIN as under `--none`)
"follows in the release after 0.1.21. Until then `--none` is the
setting that keeps a machine's questions from leaving; a rule set
does not."

Honest consequence for Branchbox: the `off` preset (egress none)
is safe from gateway-DNS forwarding; the `allowlist` preset (a
rule set) cannot close gateway-DNS forwarding client-side on
virtax <= 0.1.21 — no added rule helps, the resolver never
consults the tap rules. A bug-hunt positive on
gateway-dns-allowlist is therefore a known duplicate of #2092,
reported as such, never filed as a new bug. Direct DNS-over-UDP
to a public resolver is a separate channel and is blocked by the
allowlist deny catch-alls (see docs/PROMPT_INJECTION.md).

## Ready-to-file upstream issue draft (finding 1)

Title: `egress default-allow is documented but easy to miss —
promote it where rules are introduced / add an allowlist helper?`

Body sketch: environment (single-node 0.1.19, re-verified 0.1.21,
nested VM on boxd, outside NAT), steps (fork three branches from
one point: egress off / allow-only rule list for one /32 tcp 443 /
open; probe allowed host, non-allowlisted public IP, public DNS),
expected-by-us (allow-only branch reaches only the allowed host),
actual (it reached non-allowlisted hosts until deny catch-alls for
`0.0.0.0/0` + `::/0` ports 1–65535 were appended, after which the
differential held exactly, positive control true), an explicit
statement that this matches the documented default-allow contract
and is not filed as a bug, links to BOXD_PROOF.md and the repro
script in this repo, and the ask: promote the default-allow
sentence and the deny-catch-all pattern to where egress rules are
introduced, or add an allowlist helper that implies the
catch-alls.
