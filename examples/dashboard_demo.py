"""Deep dashboard on the fake plane: fork 3 egress presets, run a
committed + a rolled-back transactional step, then serve the
read-only dashboard (timeline / attestation / live SSE events).

    PYTHONPATH=src python3 examples/dashboard_demo.py [--port 8765]
"""
import argparse, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from branchbox import Branchbox
from branchbox.server import serve
from virtax import connect
from virtax.testing import InMemoryControl

def handler(machine, command, stdin=b""):
    return (3, b"boom", b"") if command[:1] == ["fail"] else (0, b"ok", b"")

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    box = Branchbox(connect(transport=InMemoryControl(exec_handler=handler)))
    sandbox = box.sandbox("docker.io/library/python:3.12-slim",
                          command=["sleep", "infinity"])
    branches = box.fork(box.checkpoint(sandbox), 3,
                        egresses=["off", "allowlist", "open"],
                        allow=["203.0.113.0/24"])
    box.run(branches[0], ["true"])
    box.run_transactional(branches[0], ["true"], label="step-ok")
    box.run_transactional(branches[1], ["fail"], label="step-rolled-back")
    print(f"dashboard http://127.0.0.1:{args.port}/ (read-only, Ctrl-C stops)")
    serve(box, port=args.port)

if __name__ == "__main__":
    main()
