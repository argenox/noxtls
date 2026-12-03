#!/usr/bin/env python3
"""Propagate an optional CNSA PKI fixture capability skip to CTest consumers."""

import argparse
import pathlib
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("setup", "dependent"), required=True)
    parser.add_argument("--skip-marker", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    marker = pathlib.Path(args.skip_marker)

    if args.mode == "dependent" and marker.exists():
        print("SKIP: CNSA PKI fixture generation reported unavailable crypto capability")
        return 77
    if not command:
        print("FAIL: fixture runner needs a command", file=sys.stderr)
        return 2

    if args.mode == "setup":
        try:
            marker.unlink()
        except FileNotFoundError:
            pass

    try:
        result = subprocess.run(command, check=False)
    except OSError as exc:
        print(f"FAIL: could not run fixture command: {exc}", file=sys.stderr)
        return 1

    if args.mode == "setup" and result.returncode == 77:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("optional fixture capability unavailable\n", encoding="utf-8")
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
