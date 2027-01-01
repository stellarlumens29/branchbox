# eBPF host-loading proof

> **Status update 1 Jan 2027 (supersedes stale status below):** guest/host PASS proof97 (passed=true, host_via=machine-list), Postgres fork 3/3 PASS proof131 (gate_3x=true), strict mechanical leg score 100 with host repo-code re-verify caveat. Canonical ledger: [LIVE_EVIDENCE.md](LIVE_EVIDENCE.md) / [DOSSIER.md](DOSSIER.md). Lines below are the dated record at time of writing.

Status: **live nested-guest veth lane PASSED twice, 27 Dec 2026
11:16 and 11:32 WIB** — `EBPF-LOAD-RESULT passed=true
dry_run=false failed=none sha256=da02e0e319abaeed cleanup=true`
both times: real compile, attach, filter-visible, allowed/denied
probes with pre-attach positive control, targeted detach and
cleanup, on a disposable veth pair inside the nested guest.
That is the claim, exactly: production-host loading is still
**not claimed** (no run on a production host interface), and
guest/host service slots + Postgres fork live runs remain
pending — not claimed. The compiler gained a fragment-offset
guard after that run (non-first fragments carry attacker payload
where the destination port would be read), so the current source
sha differs from `da02e0e319abaeed` and needs a fresh live run
before its exact sha is claimed loaded; the pass above stands for
the source that actually ran. Source generation + static verifier are
also judge-runnable anywhere (`examples/systems_proof.py`,
`branchbox doctor`).

## What it proves (default-deny below the rule layer)

`branchbox.systems.compile_ebpf_egress` compiles an allowlist
to a TC egress classifier that drops unmatched traffic
in-kernel, closing the documented virtax default-allow footgun
below the network-rule layer. Catch-all and IPv6 allow rules
are refused, never silently dropped.
`examples/ebpf_host_load_proof.py` requires every leg exactly
true on a live run:

| Leg | Requirement |
|---|---|
| `preflight` | plain ifname, `clang`/`clang-NN` + `tc` present (missing tools apt-installed on live runs, `BRANCHBOX_EBPF_INSTALL_TOOLS=0` opts out), interface answers `tc qdisc show` |
| `source_verified` | static verifier: declared proto, endian helpers, bounds/IHL checks, default deny, license, no catch-all |
| `compiled` | `clang -O2 -target bpf` produces a non-empty object; source is self-contained (no libbpf headers), multiarch `-I/usr/include/<triplet>` passed for `asm/types.h`, a missing header installs `linux-libc-dev` and retries once, else classified `compile:missing-header:<name>` |
| `attached` | `clsact` qdisc + `tc filter add ... egress bpf da` succeed |
| `filter_visible` | `tc filter show` lists the bpf filter |
| `allowed_probe` | TCP connect to the allowed destination succeeds after attach |
| `denied_probe` | TCP connect to the denied destination does not succeed after attach — and both probes connected **before** attach (positive control), so a dead network cannot fake the deny |
| `detached` | only our filter (fixed pref/handle) removed and verifiably gone; other tenants' egress filters are never deleted, and an occupied pref/handle slot refuses attach |
| `cleanup` | detach clean; a leftover filter fails the run |

The result JSON is bound to the exact classifier source by
sha256 (`load_evidence`), so the loaded program cannot silently
differ from the verified one. Raw command output never enters
the result; failures are classified `stage:reason` tokens.

## Run

Or one command with the guest/host + Postgres legs
(`BRANCHBOX_EBPF_CONFIRM=1` attaches live, otherwise
labelled dry-run): `python3 examples/live_proof_runner.py`
(docs/LIVE_PROOF_RUNNER.md).

Dry-run anywhere (no root, never attaches, never claims
loading):

```sh
python3 examples/ebpf_host_load_proof.py --dry-run \
  --interface eth0 --allow 93.184.216.0/24:443
# EBPF-LOAD-RESULT passed=true dry_run=true failed=none sha256=... cleanup=true
```

Live host run (operator only, CAP_BPF/root, disposable
interface — attaching a default-deny egress classifier to a
production interface will drop its unmatched traffic):

```sh
sudo python3 examples/ebpf_host_load_proof.py \
  --interface <iface> --allow 93.184.216.0/24:443 \
  --probe-allow 93.184.216.34:443 \
  --probe-deny 1.1.1.1:53 --confirm-attach
echo "exit=$?"
```

Capture only the `EBPF-LOAD-RESULT` line plus exit code.
Without `--confirm-attach` a live run refuses (exit 2) before
touching the interface. `BRANCHBOX_EBPF_QUIET=1` prints only
the short line. Probes are IP literals only; `--allow` is
`cidr:port[:tcp|udp]`, repeatable, IPv4, no catch-all.

## Honesty boundary

The compiler is IPv4-only by refusal, not by silent omission.
Loading needs CAP_BPF/root and a kernel with TC BPF. The
27 Dec 2026 passes above measured that end to end on the
nested guest's disposable veth lane; they do not measure a
production host interface, so host production loading stays
unclaimed until an operator run there exits 0.

`--setup-veth` creates a disposable veth pair + peer network
namespace with listeners on 18080 (allowed) / 18081 (denied),
so the positive control is reachable by construction —
external probes were unreachable inside the nested guest.
Cleanup (listener, netns, veth) is part of the cleanup leg.
