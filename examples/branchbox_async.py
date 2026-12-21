"""AsyncBranchbox fan-out: fork concurrently, run_all concurrently.

Default is --fake (in-memory fake control plane, NOT a virtax cluster).
Pass --real to run against a cluster via VIRTAX_API / VIRTAX_API_KEY.
"""
import argparse
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from branchbox import AsyncBranchbox
from virtax import aconnect


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--real", action="store_true",
                        help="real cluster via VIRTAX_API (default: fake)")
    args = parser.parse_args()

    if args.real:
        print("REAL CLUSTER MODE: talking to VIRTAX_API")
        client = aconnect()
    else:
        from virtax.testing import AsyncFakeTransport, InMemoryControl
        print("FAKE MODE: in-memory fake control plane, NOT a virtax cluster")
        client = aconnect(transport=AsyncFakeTransport(InMemoryControl()))

    box = AsyncBranchbox(client, default_ttl=900)
    sandbox = await box.sandbox("docker.io/library/python:3.12-slim",
                                command=["python3"], args=["-c", "import time; time.sleep(86400)"], egress="off")
    point = await box.checkpoint(sandbox, name="before-risky-change")
    branches = await box.fork(point, 4, egress="off")
    results = await box.run_all(
        branches,
        [["python3", "-c", f"print('branch {i}')"] for i in range(4)])
    for branch, result in zip(branches, results):
        print(f"{branch.name} code={result.code} out={result.text.strip()!r}")
    print("meter", json.dumps(box.meter_summary()))
    winner = await box.keep_winner(branches[0])
    print(f"winner {winner.name} kept; remaining={sorted(box.branches)}")
    await client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
