# Draft upstream issue — egress default-allow footgun (not a bug)

Status: **DRAFT, NOT FILED.** This file is a ready-to-paste issue for
the virtax maintainers (boxd-sh/virtax), written from a real-cluster
measurement during the hackathon. It has not been submitted anywhere.
Framing, checked against the docs before drafting: this is **not a
bug report**. Egress rule lists are documented default-allow —
"Traffic no rule matches leaves"
(https://docs.virtax.dev/internals/machine-network), and the Rust
SDK's `Egress::Rules` doc says the first matching rule decides and
"what none matches may leave"
(https://docs.rs/virtax/latest/virtax/enum.Egress.html). The ask is
only that this sentence (and the deny-catch-all pattern) be promoted
to where egress rules are introduced, or that an allowlist helper
imply the catch-alls — because the obvious allowlist shape fails
open silently. Before filing: re-run the allow-only variant on the
then-current virtax release (see "Honesty / limits") and strip
anything environment-specific that no longer applies. Context and the other
upstream findings Branchbox defends against:
[docs/UPSTREAM_FINDINGS.md](UPSTREAM_FINDINGS.md); standalone
allow-only vs allow+deny repro: `examples/egress_allowlist_repro.py`.

Suggested title:

> Egress default-allow is documented but easy to miss — promote it
> where rules are introduced / add an allowlist helper?

---

## Summary

Setting a machine net's egress to a rule list containing only
`allow` rules does **not** restrict egress to those rules. Traffic
that matches no allow rule still leaves the machine. To actually
close egress, the list must end with explicit deny catch-alls for
both families, all ports:

```text
allow  <allowed-range>  ports [443]
deny   0.0.0.0/0        ports [1-65535]
deny   ::/0             ports [1-65535]
```

This is the documented contract, and we are not filing it as a
bug: the internals page states "Traffic no rule matches leaves"
and the Rust SDK's `Egress::Rules` doc says the first matching
rule decides and "what none matches may leave". The problem is
placement, not correctness. At the point of use — the SDK types
`Egress = boolean | readonly Rule[]` and
`Rule = { action: "allow" | "deny", to, protocol?, ports? }` — no
statement of the default action travels with the type, and the
natural reading of "egress: [allow X]", the reading a
sandbox/allowlist user will make, is "only X may leave". As
measured, that reading fails open silently: the allowed host
works, so the misconfiguration looks like success until someone
probes a non-allowlisted destination.

So the ask is narrow: promote the default-allow sentence (and the
deny-catch-all pattern below) to wherever egress rules are
introduced, or offer an allowlist helper/mode that implies the
catch-alls. No semantics change is being requested.

## Environment

- First observed: 24 Dec 2026, virtax **0.1.19**, single-node cluster
  inside a nested Ubuntu VM (8 vCPU / 16 GiB, kernel
  7.0.0-56-generic) on a boxd machine, NAT out through the host, so
  outside destinations were genuinely reachable. Full environment
  and raw JSON: `docs/BOXD_PROOF.md` in
  https://github.com/stellarlumens29/branchbox
- Re-verified with the workaround applied: 25 Dec 2026, same VM
  upgraded in place 0.1.19 → 0.1.20 → **0.1.21**; the fixed
  allowlist (allow + deny catch-alls) held exactly, with positive
  control. The allow-only variant was **not** re-run on 0.1.21, so
  we do not claim the behaviour is unchanged there — only that the
  workaround still works there.

## Observed

Three branches forked from one point, same probes inside each
(HTTPS to the allowed host, HTTPS to a non-allowlisted public IP,
DNS over UDP to a public resolver), with the allowlist branch
initially configured with allow rules only:

- `egress: false` branch: all probes blocked.
- allow-rules-only branch: allowed host reached — **and
  non-allowlisted hosts reached too**.
- `egress: true` branch: everything reached (positive control: the
  outside was reachable, so blocked probes elsewhere are policy,
  not topology).

After appending `deny 0.0.0.0/0` and `deny ::/0` (ports 1–65535,
no protocol restriction) after the allow rules, the differential
held exactly on 0.1.19 and again on 0.1.21:

| preset | https-allowed | https-other | dns-udp-public |
|---|---|---|---|
| off | blocked | blocked | blocked |
| allowlist (allow + deny catch-alls) | reached | blocked | blocked |
| open | reached | reached | reached |

`positive_control: true` on both runs. Raw JSON, machine/point IDs,
and reproduce commands are in `docs/BOXD_PROOF.md` (linked above);
the proof script is `examples/egress_proof_real.py` in the same repo
and fails closed on a cluster without outside NAT.

## Ask

Default allow is the documented contract; we are not asking for a
semantics change. Either or both of:

1. **Promote the sentence** — state the default action next to
   `Egress`/`Rule` in the SDKs and wherever egress is introduced,
   with the deny-catch-all pattern shown as the way to write an
   allowlist; or
2. **An allowlist helper/mode** that implies the catch-alls, so
   the safe shape is the easy shape.

An SDK-level warning for the allow-rules-without-catch-all shape
would also prevent the silent fail-open. (In Branchbox we refuse
raw allow lists that do not end with both deny catch-alls, and
our allowlist preset appends them automatically — happy to share
that validation logic.)

## Repro

Needs a cluster whose machines have real outside egress (NAT);
on a cluster with no outside route every probe fails and the
footgun is invisible. Using this repo's Python SDK directly (Branchbox's
preset layer now rejects the unclosed shape, so go under it):

```python
from virtax import connect

client = connect()  # VIRTAX_API / VIRTAX_API_KEY
# `machine` = any running machine with a net named "main" and an
# image that has python3; resolve example.com first and allow its /32.
allowed_ip = "<example.com IPv4>"

# 1) Allow-only: the shape that fails open.
client.machine.set_egress(machine, "main", [
    {"action": "allow", "to": f"{allowed_ip}/32", "ports": [443]},
])
# Probe from inside: HTTPS to allowed_ip:443 succeeds (expected),
# but TCP to a non-allowlisted public IP:443 and DNS/UDP to a
# public resolver also succeed (the finding).

# 2) Workaround: append deny catch-alls, both families, all ports.
client.machine.set_egress(machine, "main", [
    {"action": "allow", "to": f"{allowed_ip}/32", "ports": [443]},
    {"action": "deny", "to": "0.0.0.0/0",
     "ports": [{"from": 1, "to": 65535}]},
    {"action": "deny", "to": "::/0",
     "ports": [{"from": 1, "to": 65535}]},
])
# Same probes: only the allowed host is reached.
```

Probe code (run inside the machine) and the full off/allowlist/open
differential: `examples/egress_proof_real.py` in the Branchbox repo.
Control for topology: repeat with `egress: true` (everything must
be reached) and `egress: false` (nothing may be reached); without
that positive control, "blocked" proves nothing.

## What we ship (refused in code, not just documented)

- Allowlist preset always ends with `deny 0.0.0.0/0` + `deny ::/0`,
  ports 1–65535, no protocol restriction, after the allow rules.
- Raw rule lists carrying `allow` rules without both catch-alls
  after the last allow are rejected client-side with an error
  naming the fix. Deny-only lists stay legal (explicit
  open-minus-one-range).

## Impact

Anyone building an allowlist-style sandbox on egress rules — the
obvious use for AI-agent containment — gets open egress while
believing they have an allowlist, with no error and no visible
symptom, unless they have already met the default-allow sentence
in the internals page or the Rust enum doc. The semantics are
working as documented; the footgun is that the documentation does
not travel with the type at the point of use.

## Honesty / limits

- One environment: single-node cluster in a nested VM on boxd.
  Not tested on a multi-node cluster or other topologies.
- Allow-only fail-open observed on 0.1.19 (24 Dec 2026), matching
  the documented default-allow contract — not claimed as a bug. On 0.1.21 only
  the workaround was re-verified; whether allow-only still fails
  open there is untested by us and should be re-checked before
  filing/closing.
- Probes were IPv4 (HTTPS allowed/other, DNS-UDP). The `::/0` deny
  is included as the symmetric closure; we did not measure an
  IPv6 fail-open separately.
- Same-network machine-to-machine traffic is not egress-filtered
  (measured separately); that is a different, already-understood
  property, not part of this issue.
- No claim about intent or severity beyond the above: this is a
  documentation-placement / helper request about a documented
  default-allow footgun with a measured fail-open consequence,
  not a bug report and not a claimed vulnerability in the packet
  path — with the catch-alls present, filtering held exactly.


## Known-duplicate verification (26 Dec 2026) — do not file fork/gateway as new

Checked live against docs + upstream issues before any filing:

- **fork-no-egress = duplicate of #2174, documented default.**
  Maintainer confirmed the cluster does as written; fork guide
  updated 26 Dec 2026 states egress is not taken over and new
  nets let everything out unless egress is given again. Filing
  this as a new bug would be a duplicate and refuted by the guide.
- **gateway-dns-allowlist = duplicate of #2092, fix scheduled.**
  Maintainer confirmed resolver forwards for any rule set (only
  `--none` gets NXDOMAIN), since 0.1.11, fix in release after
  0.1.21. Gateway reply under egress-none is documented NXDOMAIN;
  only rcode 0 + answer records count as forwarding.

Ready-to-paste **comment** drafts (only if a live Branchbox run
reproduces on a stated version; fill ids, do not post without
maintainer go-ahead — status: NOT POSTED):

> Reproducing #2092 from Branchbox's bug-hunt suite on virtax
> <version>, single-node nested VM: allowlist branch (one /32
> tcp 443 + deny 0.0.0.0/0 + deny ::/0) gateway DNS query for
> example.com returned rcode=<n> ancount=<n> (forwarded), while
> egress-none branch returned NXDOMAIN ancount=0 and direct
> public-resolver DNS was blocked. Machine/point ids: <ids>.
> Happy to share the probe script; no new claim beyond #2092.

> Confirming #2174 behaviour from Branchbox (which restates
> egress on every fork for exactly this reason) on virtax
> <version>: raw fork without stated egress reached outside
> (<probe>), fork with egress restated as none did not.
> Machine/point ids: <ids>. Not a new report — evidence for the
> default-change decision only.
