# Virtax latest integration audit — 30 Dec 2026

Latest official release checked: **0.1.27** (rules 15, closes 35
issues; upgrade **from 0.1.26** only, rules irreversible once
raised). Installer pin `VIRTAX_INSTALL_VERSION=0.1.27` with
sha256-verified binaries. Proof cluster last live on **0.1.25**;
live legs are **not yet proven on 0.1.27**.

## Staged upgrade guard (new)

`live_proof_runner.render_cluster_toml` no longer rewrites an
explicit older `[release] version` straight to 0.1.27. It renders
only the next step (`0.1.25 -> 0.1.26 -> 0.1.27`), matching the
official upgrade path. Fresh/`latest`/absent pins render 0.1.27.
Regression tests cover 0.1.25, 0.1.26 and 0.1.27 pins.

## Draft-bug duplicate check (not filed)

Our 30 Dec capture (guest echo worker/init unreachable, host probe
serving, Postgres `source-ready:machine-stopped`, eBPF attach
permission-denied with `unprivileged_bpf_disabled=2`) has **no exact
duplicate** found in official issues, but close neighbours exist —
so it must not be filed as a new Virtax bug without a clean
reproduction on a supported setup:

| Neighbour | Why it matters |
|---|---|
| #2889 init socket leak after ~1000 wakes, init stops answering | Same symptom family (init unreachable), different trigger |
| #2962 first-second exec fails after 0.1.25->0.1.26 point upgrade | Init-library swap race; relevant to staged upgrade |
| #2446 open exec dies when machine paused >10s | Same `Unavailable: worker or init does not answer` text |
| #2210 pool reserve stalls existing machines, phase stays running | Pool-full can masquerade as init unreachable |
| #2175 <20 GiB free worker disk hangs first write, init timeout | Disk reserve, not init bug |
| #2049 boxd kernel lacks config for host module | Nested/boxd kernel limits are known |
| #2092 / #2174 egress DNS / fork inheritance | Already known duplicates, never refile |

## Bug vs our integration — verdict

- **eBPF permission-denied: integration/kernel policy, not Virtax.**
  `unprivileged_bpf_disabled=2` is the hardened distro default;
  unprivileged `bpf()` returns EPERM by design. Root/CAP_BPF in the
  nested guest is required; do not loosen the sysctl.
- **Guest/init unreachable + Postgres stopped: unproven, leaning
  integration.** Confounders in our setup: nested QEMU guest on
  boxd (not bare metal), pool accumulation (PoolFull, dozens of
  10 GiB disks, logical pool raised 60->600 GiB), registry address
  forwarding, image-reference kind mismatch (fixed locally),
  cluster.toml growth (fixed, idempotent), `/dev/kvm` permission
  loss on restart. Each was a real local cause found and fixed.
  A Virtax bug claim needs: fresh single-node supported host,
  staged 0.1.26->0.1.27, clean pool/registry/image digest,
  `machine.exec(["true"])` 5/5, then the failing leg alone with
  exit/boot code captured.
- **Config checklist before any live claim:** pool free segments
  and worker-disk reserve, registry reachable from guest at the
  cluster-facing address, proof image digest-pinned (not tag,
  not localhost, not disk `dsk_` mixed with OCI kind), guest/host
  service image identical, kernel/host-module DKMS for the running
  kernel, eBPF as root on a veth only.

No bug report was submitted from this audit.
