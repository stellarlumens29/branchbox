# Branchbox — Python SDK for virtax + forkable AI sandboxes

Built during the virtax holiday hackathon (21 Dec 2026 – 2 Jan 2027).
Everything in this repository is new work from the hackathon period; it is
written against the public virtax control API protos and mirrors the
TypeScript SDK's surface and semantics where they exist.

Two packages in one distribution (`branchbox` on PyPI, so the name does not
claim to be the official virtax package):

- **`virtax`** — a Python SDK for virtax. Sync and async clients, typed
  resources, the same six failure classes and kebab-case error codes as the
  TypeScript SDK, `VIRTAX_API` / `VIRTAX_API_KEY` env handling identical to
  `vx`, TLS for `https://` API names and plaintext `:7400` on the cluster LAN.
- **`branchbox`** — forkable AI sandboxes on virtax **points** (snapshots
  with memory): checkpoint a running sandbox, fork it into N branches that
  carry on from the same instant, run a different attempt in each with
  per-branch egress rules, meter locally, keep the winner, discard or roll
  back the rest.

## Quick start (SDK)

```python
from virtax import GiB, connect

client = connect()  # VIRTAX_API / VIRTAX_API_KEY, as vx reads them
image = client.image.oci("docker.io/library/nginx:1.29")
machine = client.machine.create(name="quick-start", from_=image,
                                cpus=2, memory=GiB(2), wait=True)
print(client.machine.exec(machine, ["uname", "-a"]).text)
client.machine.stop(machine, force=True, wait=True)
client.machine.remove(machine, disks="boot")
client.close()
```

Async is the same shape: `from virtax import aconnect`, then `await` calls.

## Quick start (Branchbox)

```python
from virtax import connect
from branchbox import Branchbox

box = Branchbox(connect())
sandbox = box.sandbox("docker.io/library/python:3.12-slim",
                      command=["python3"],
                      args=["-c", "import time; time.sleep(86400)"])  # egress off
point = box.checkpoint(sandbox, name="before-risky-change")
branches = box.fork(point, 3)                          # 3 parallel attempts
results = box.run_all(branches, [["python3", "fix_a.py"],
                                 ["python3", "fix_b.py"],
                                 ["python3", "fix_c.py"]])
box.keep_winner(branches[results.index(min(results, key=lambda r: r.code))])
print(box.meter())
```

No cluster handy? `branchbox --fake` runs the same story against the
in-memory fake control plane in `virtax.testing` (a test double, clearly
labelled — not a virtax cluster).

## How it talks to virtax

One SDK call is one control-API gRPC call, dict-shaped at the wire layer
exactly like the TypeScript SDK's internal Wire. Messages are built
dynamically from a protobuf descriptor set generated from the virtax proto
files, so the SDK tracks the API instead of a stale codegen snapshot:

```sh
pip install grpcio-tools
python scripts/generate_protos.py --virtax ~/path/to/virtax-checkout
```

## Status / honesty box

- Core namespaces implemented and unit-tested against the fake:
  network, disk, point, image, machine, machine.fs (see ARCHITECTURE.md
  for exact coverage vs the TypeScript SDK).
- Not yet: ingress/host/port/zone, secrets, registry, access, node/cluster,
  events, certificates, usage, guest/host services, spawn/join/tunnel/console
  streaming processes, leader following.
- Real-cluster verification is pending a free KVM server (the hackathon's
  own requirement); until then every claim here is fake-verified only.

## License

Apache-2.0, same as the virtax SDKs and API.
