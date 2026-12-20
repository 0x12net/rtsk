#!/usr/bin/env python3
"""Stable time merge for rtsk JSON Lines logs. Use - for stdin."""
import argparse
import heapq
import json
import sys
from contextlib import ExitStack


def read_rows(stream):
    for number, line in enumerate(stream, 1):
        try:
            row = json.loads(line)
            if type(row["t"]) is not int:
                raise ValueError("expected integer timestamp")
            yield row
        except (KeyError, TypeError, ValueError) as exc:
            sys.exit(f"{stream.name}:{number}: {exc}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="+")
    args = parser.parse_args()
    with ExitStack() as stack:
        logs = [read_rows(sys.stdin if name == "-" else
                          stack.enter_context(open(name, encoding="utf-8")))
                for name in args.logs]
        for row in heapq.merge(*logs, key=lambda item: item["t"]):
            print(json.dumps(row, separators=(",", ":")))


if __name__ == "__main__":
    main()
