"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .client import PassiveClient
from .findings import RANK
from .report import to_console, to_json, to_markdown
from .scanner import scan
from .target import TargetError, parse_target

LEGAL = ("Only assess sites you own or have written permission to assess. "
         "Pass --authorized to confirm that you do.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="passive-audit",
                                description="Passive web security posture checker. " + LEGAL)
    p.add_argument("target", help="URL, hostname or IP address (path and query are ignored)")
    p.add_argument("--authorized", action="store_true",
                   help="confirm you own the target or hold written permission to assess it (required)")
    p.add_argument("--json", metavar="FILE", help="write the JSON report to FILE")
    p.add_argument("--markdown", metavar="FILE", help="write the Markdown report to FILE")
    p.add_argument("--timeout", type=float, default=10.0, help="network timeout in seconds (default 10)")
    p.add_argument("--delay", type=float, default=0.5, help="seconds between requests (default 0.5)")
    p.add_argument("--fail-on", choices=[s for s in RANK if s != "pass"],
                   help="exit with status 1 if a finding of this severity or worse exists")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.authorized:
        print("Refusing to run: " + LEGAL, file=sys.stderr)
        return 2
    try:
        target = parse_target(args.target)
    except TargetError as exc:
        print(f"Invalid target: {exc}", file=sys.stderr)
        return 2
    result = scan(target, PassiveClient(timeout=args.timeout, delay=args.delay), timeout=args.timeout)
    print(to_console(result))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(to_json(result))
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(result))
    if args.fail_on:
        limit = RANK[args.fail_on]
        if any(RANK[f.severity] <= limit and f.severity != "pass" for f in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
