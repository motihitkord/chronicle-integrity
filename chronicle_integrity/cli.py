from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .core import ArchiveError, compare, seal, verify


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="chronicle-integrity",
        description="Check local snapshots and append-only JSONL histories.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser("verify", help="verify one archive and its manifest")
    check.add_argument("archive", type=Path)
    stamp = commands.add_parser("seal", help="emit a manifest for a validated default layout")
    stamp.add_argument("archive", type=Path)
    diff = commands.add_parser("compare", help="verify two archives and their history prefix")
    diff.add_argument("previous", type=Path)
    diff.add_argument("current", type=Path)
    args = parser.parse_args(argv)

    try:
        if args.command == "verify":
            verify(args.archive)
            print("Archive verified.")
        elif args.command == "seal":
            sys.stdout.write(seal(args.archive))
        else:
            compare(args.previous, args.current)
            print("Both archives verified; event history is append-only.")
    except ArchiveError as error:
        print(f"chronicle-integrity: {error}", file=sys.stderr)
        return 1
    return 0
