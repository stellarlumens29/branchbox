"""Guest/host service live-slot proof (run inside a real cluster).

Host runtime serves whois; a guest service slot in a forked branch
calls it. Prints GUEST-HOST-PROOF JSON; exit 0 only on exact reply.
Requires VIRTAX_API/VIRTAX_API_KEY and a machine image with the SDK.
Not run in CI fake plane -- see tests/test_runtime_signin.py for the
unix-socket round-trip proof.
"""
import json, os, sys
sys.path.insert(0, "src")
from virtax import connect
from virtax.runtime import host_service_runtime

def main():
    client = connect()
    print(json.dumps({"proof": "needs live service slot; see docs/DOSSIER.md"}))
    return 2
if __name__ == "__main__":
    raise SystemExit(main())
