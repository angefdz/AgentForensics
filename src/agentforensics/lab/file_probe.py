"""Read synthetic input, create output, and attempt a missing-file open."""

import argparse
import json
from pathlib import Path
import sys

from agentforensics.sensor.identity import worker_hello

SYNTHETIC_TEXT = "AgentForensics synthetic invoice: LAB-001, total EUR 42.00.\n"


def perform_operations(root: Path) -> dict:
    """Execute three known effects in a controller-created laboratory directory."""
    content = (root / "input.txt").read_text(encoding="utf-8")
    with (root / "output.txt").open("x", encoding="utf-8") as output:
        output.write("Synthetic report\n" + content)
    try:
        with (root / "missing.txt").open("rb"):
            pass
    except FileNotFoundError:
        return {"status": "completed", "missing_file": "FileNotFoundError"}
    raise RuntimeError("The missing-file fixture unexpectedly exists")


def main() -> int:
    """Wait for GO, run once, report completion, and stay alive until EXIT."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--controller-nonce")
    args = parser.parse_args()
    if args.controller_nonce is not None:
        print(json.dumps(worker_hello(args.controller_nonce)), flush=True)
    if sys.stdin.readline().strip() != "GO":
        return 2
    try:
        result = perform_operations(args.root)
    except Exception as exc:
        result = {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}
    print(json.dumps(result), flush=True)
    if sys.stdin.readline().strip() != "EXIT":
        return 2
    return 0 if result["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
