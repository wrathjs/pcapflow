"""argparse entrypoint. jsonl flows to stdout, stats to stderr."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .extract import extract_flows


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pcapflow",
        description="Turn a pcap capture into JSONL network flows.",
    )
    p.add_argument("capture", type=Path, help="path to .pcap or .pcapng")
    p.add_argument("-o", "--output", type=Path, default=None,
                   help="write jsonl here instead of stdout")
    p.add_argument("--idle-timeout", type=float, default=120.0,
                   help="seconds of silence before a flow closes (default 120)")
    p.add_argument("--stats", action="store_true",
                   help="print a summary table to stderr")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    out = args.output.open("w", encoding="utf-8") if args.output else sys.stdout
    count = 0
    total_bytes = 0
    try:
        for flow in extract_flows(args.capture, idle_timeout=args.idle_timeout):
            out.write(json.dumps(flow.to_dict()) + "\n")
            count += 1
            total_bytes += flow.bytes_fwd + flow.bytes_rev
    except FileNotFoundError:
        print(f"pcapflow: no such file: {args.capture}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"pcapflow: {exc}", file=sys.stderr)
        return 2
    finally:
        if args.output:
            out.close()

    if args.stats:
        print(f"flows: {count}", file=sys.stderr)
        print(f"bytes: {total_bytes}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())