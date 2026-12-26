# Guest/host live-slot proof

Status: proof package ready; live run pending on a cluster whose
config declares the two services below. The runtimes themselves are
unit-tested over real unix-socket gRPC round trips
(`tests/test_runtime_signin.py`); this proof exercises them inside
actual virtax guest/host service slots.

## Recipe (nested VM on boxd, virtax 0.1.21)

1. Bake the SDK into the service image (or mount the repo at
   `/opt/branchbox` and `pip install grpcio protobuf` in the image).
2. Add to `cluster.toml` and restart the cluster:

```toml
[[cluster.guest_services]]
name = "branchbox-echo"
image = "python:3.12-slim"
command = ["python3", "/opt/branchbox/examples/guest_host_live_slot.py", "guest"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]

[[cluster.host_services]]
name = "branchbox-whois"
at = "10.64.0.10"
image = "python:3.12-slim"
command = ["python3", "/opt/branchbox/examples/guest_host_live_slot.py", "host"]
```

3. Run the client leg:

```sh
VIRTAX_API=<cluster> VIRTAX_API_KEY=<key> \
  python3 examples/guest_host_live_slot.py client
```

Exit 0 and a `GUEST-HOST-PROOF` JSON line with `"passed": true`
means: both services listed by the cluster, guest service attached
to a fresh machine and its raw echo method answered exactly through
Inside.Call, and the host service answered `/whois` from inside the
machine. Any leg failing exits 1 with the partial JSON — no silent
pass.
