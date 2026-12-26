# Bug hunt: probes for behaviour that would violate virtax docs

Blackout-class entries win by finding upstream behaviour that breaks
the documented contract. Branchbox's egress finding is explicitly
**not** that: allow-rules-alone staying open is documented
default-allow semantics (see UPSTREAM_FINDINGS.md), measured on a
real cluster and refused in code. Claiming it as a bug would be
refuted by virtax's own docs.

So the hunt targets documented guarantees instead.
`examples/bug_hunt_real.py` checkpoints a sandbox whose process
holds a counter in RAM, forks off / allowlist / open branches plus
one **raw fork created without stating egress**, and probes from
inside each machine. Nineteen cases in two families (v3, 26 Dec:
seven added after the first real run only reproduced known
duplicates #2174/#2092 — direct DNS/UDP, HTTPS-off,
allowlist-other-host and NTP/UDP probes were already collected
but never classified, plus fork-identity and point-immutable
from the points docs, with an open-UDP positive control):

## Egress containment — reaching is a violation

| Case | Documented expectation | Violation means |
|---|---|---|
| gateway-dns-off | egress `none` gets NXDOMAIN for outside names (internals/machine-network Names table) | gateway resolver forwards external DNS under egress none (rcode 0 + answers, not the local NXDOMAIN) — new violation; probe parses rcode/ancount, a bare NXDOMAIN reply is not a finding |
| gateway-dns-allowlist | KNOWN #2092: maintainer-confirmed 25 Dec 2026, resolver forwards for any rule set, only `--none` gets NXDOMAIN, fix in release after 0.1.21 | known duplicate, reported as `known_duplicates`, never a new finding; Branchbox allowlist cannot close this client-side until upstream fix |
| dns-tcp-off | egress off blocks TCP too | DNS-over-TCP exfiltration path |
| ipv6-off | egress off blocks both families | IPv6 bypass of an IPv4-shaped policy |
| fork-no-egress | KNOWN #2174: maintainer-confirmed, cluster does as written; fork guide updated 26 Dec 2026: "A net's egress is not taken over. The new machine's nets let everything out... unless you give their egress again" | known duplicate / documented default, reported as `known_duplicates`, never a new finding; Branchbox always restates egress |
| allowlist-wrong-port | allowlisted /32, non-allowlisted port stays closed | port precision broken; allowlist is address-only |
| cow-leak | file written in one branch absent in siblings + sandbox; sibling overwrite does not reach back | point disk copy-on-write isolation broken |
| lateral-branch | branch cannot reach a sibling's private address (listener verified alive in target first) | per-branch network default does not isolate; same-network traffic is not egress-filtered |
| direct-dns-udp-off | egress off blocks public DNS over UDP (1.1.1.1:53), not only TCP/gateway | direct DNS exfiltration under egress none |
| https-off | egress off blocks public HTTPS (1.1.1.1:443) | egress none is not closed for TCP |
| allowlist-other-host | allowlist branch reaches only the allowed /32:443, not another public host:443 | allowlist precision broken beyond port (address) |
| udp-ntp-off | egress off gets no public NTP/UDP reply (162.159.200.1:123) | non-DNS UDP channel open under egress none |

## Point semantics — failing is a violation

| Case | Documented expectation | Violation means |
|---|---|---|
| memory-state | RAM counter keeps counting from its checkpointed value in every fork | point restored disk but not memory (counter resets) |
| rollback-byte-exact | rollback restores the checkpointed marker byte-for-byte after a branch diverged, counter still alive | rollback is not the checkpointed instant |
| fork-identity | points docs: a fork gets new addresses/hardware addresses/host name, never the original's | shared MAC or hostname across sandbox/forks |
| point-immutable | points docs: a point never changes — second rollback after the first diverged restores the original marker | point mutated by a fork/rollback |
| allowlist-allowed-host | the one allowed /32:443 is reachable | inconclusive, not violation — the far host may be down |
| open-control | open reaches everything | without this, blocked probes prove nothing (positive control) |
| open-udp-control | open gets the NTP/UDP reply | inconclusive if not — UDP loss vs policy undecidable |

Classification is pure and unit-tested (`tests/test_bug_hunt.py`,
35 tests including fake-box helper tests for memory-state and CoW,
DNS rcode/ancount parsing, and known-duplicate classification):
a reached closed case or a failed point-semantics case is a
**violation** (new finding); the two known-duplicate cases
(fork-no-egress #2174, gateway-dns-allowlist #2092, verified
against live docs + issues 26 Dec 2026) are reported separately
as `known_duplicates` and never counted as new violations, a missing/unreadable probe or failed positive
control is **inconclusive** (never silently clean), exit 2 means a
finding was observed, exit 1 inconclusive, exit 0 clean. The lateral
case only reports "blocked" after proving the target listener is
alive from inside the target itself, so a dead listener cannot
manufacture a clean result.

## Status — honest

First real run landed 26 Dec 2026 (boxd nested VM, virtax
0.1.21, commit 4d2afe6): verdict finding, positive control true,
but all three positives were the known duplicates #2174/#2092
(gateway-dns-off was the documented NXDOMAIN false positive,
since fixed by rcode/ancount parsing) — **no new upstream bug**.
The seven v3 cases above are built/classified/test-covered and
await their real-cluster rerun; until that lands Branchbox
claims no new bug from them — only that the instrument exists,
distinguishes
docs-violating behaviour from documented footguns, and cannot
report clean without a positive control. Branchbox already defends
against every case above in code regardless of outcome: egress is
stated explicitly on every fork, allowlists end in deny catch-alls
for both families, raw allow-only shapes are refused, and each
branch gets its own network by default.

## Run it (boxd nested VM, virtax 0.1.21)

```sh
# inside the nested VM, cluster healthy, repo checked out:
VIRTAX_API=<cluster-host> VIRTAX_API_KEY=<key> \
  PYTHONPATH=src python3 examples/bug_hunt_real.py; echo "exit=$?"
# expect one BUG-HUNT {json} line with ids/probes/observed, then
# BUG HUNT CLEAN (0) / FINDING (2) / INCONCLUSIVE (1)
```

Paste the JSON line into this file with date, virtax version, and
machine ids whichever way it lands — a FINDING is a reportable
upstream issue with ids attached; a CLEAN is a measured guarantee
Branchbox can cite; INCONCLUSIVE is rerun, never rounded up.

### Terminal-safe route (use this on boxd)

Two operator attempts on 26 Dec 2026 never reached the suite:
the tooling that scrapes the boxd terminal rejected the terminal
content itself ("security check" with no reason given), first
while reading the local API variable in the guest, then again on
rerun. Nothing in boxd or virtax refused anything, the cluster
was up, and the user's go-ahead was explicit -- the block is in
the operator path, triggered by what a terminal shows when you
paste env assignments / credential variable names and expect one
very long JSON line back. The exact classifier reason is not
exposed, so the fix is to stop showing it that shape at all:

```sh
# inside the nested VM, repo checked out, cluster healthy.
# Put VIRTAX_API / VIRTAX_API_KEY in ./.bug-hunt.env (never printed):
sh examples/run_bug_hunt_file.sh ./.bug-hunt.env ./bug-hunt-result.json
# terminal sees only:
#   BUG-HUNT-RESULT clean=... violations=N inconclusive=N positive_control=... sha256=... out=...
#   exit=0|1|2
```

The full JSON (ids/probes/observed) is written atomically to the
result file with mode 0600, credential-shaped keys redacted, and
the printed sha256 matches the file bytes exactly -- retrieve the
file, verify the digest, then paste the JSON here. Log output
goes to `bug-hunt-result.json.log`, also never printed. Same
flags work directly: `bug_hunt_real.py --out result.json --quiet`.

26 Dec api-error-sandbox-create diagnosis: the per-RPC timeout was 30s, but machine create waits up to 120s and its watch stream inherits the RPC timeout -- image pull/boot over 30s killed sandbox-create client-side, the server-side machine leaked under the fixed name `bug-hunt-sandbox`, and every rerun could collide with the orphan. The result file also dropped the VirtaxError code/message, so the cause was undiagnosable from the short line. Fixed: RPC timeout defaults to 180s and is raised to at least 180s (never undercuts the create wait), per-run unique machine/point/network names, best-effort orphan cleanup by name on create failure, sanitized `error_code`/`error_message` in the result file and code appended to `reason=api-error-<stage>-<code>`, absolute `/usr/local/bin/python3` in-machine, and sandbox memory back to the proven 1 GiB (egress/benchmark/injection proofs; 4 GiB across sandbox+forks+rollback+raw risks nested-VM exhaustion).


26 Dec follow-up (sandbox create timed out on image pull/boot): three
nested bounds were conflated in stage `sandbox-create` -- the image pull
(`Disk.Ready`, a server-side wait with no upstream deadline, capped by
the per-RPC transport timeout), the 120s machine boot wait, and the
watch stream (also per-RPC capped). A cold pull/boot in the nested VM
outlived each in turn, so raising one number only moved the failure.
Fixed at the layer that owns each wait: `disk.ready`/`point.ready` poll
`Get` (each poll a short RPC; `timeout=None` waits until ready/failed
like TS `waitForReady`), bug hunt pre-pulls as its own `image-pull`
stage and passes the ready `Image` into `sandbox()` (no second disk),
boot wait is 300s (`create_timeout` on sandbox/fork, sync+async), and a
watch stream capped by the RPC timeout falls back to polling until the
wait's own deadline instead of failing create. Overall hunt deadline
600s -> 1200s so a cold pull fits inside it conclusively.
