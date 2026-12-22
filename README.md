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

- Full namespace parity with the TypeScript SDK: 177/177 methods, sync
  and async, 155/155 control RPCs with in-memory fake handlers, 104 unit
  tests (see ARCHITECTURE.md for the exact inventory,
  docs/API.md for the Branchbox surface, docs/TESTING.md for the suite).
- **Verified against a real virtax cluster**, not just the fake: the
  `branchbox-real-demo` workflow installs virtax single-node on a free
  GitHub Actions runner (kernel 7.0, /dev/kvm), generates the descriptor
  from the official protos, and runs `examples/branchbox_demo.py --real`
  end to end — sandbox, checkpoint, fork 3 branches with different egress
  presets, run, diff, meter, keep winner, rollback. Passing run:
  https://github.com/stellarlumens29/branchbox/actions/runs/50873541023
- Not yet: guest/host service runtimes (serveGuestService /
  hostServiceRuntime) and the `signIn()` wrapper; pair/paired RPC helpers
  exist. Descriptor generation is a documented build step, not yet bundled
  into a published wheel.

## License

Apache-2.0, same as the virtax SDKs and API.
