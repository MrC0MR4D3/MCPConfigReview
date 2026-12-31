"""CLI: compare two local files without exposing input values."""
import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import ConfigError, load_config, needs_review, review


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Review MCP config changes without printing server names or values."
    )
    parser.add_argument("before", type=Path, help="Approved baseline (.json or .toml)")
    parser.add_argument("after", type=Path, help="Proposed config (.json or .toml)")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--json", action="store_true", help="Print a structured value-free report")
    args = parser.parse_args(argv)
    try:
        before = load_config(args.before)
    except ConfigError as exc:
        print(f"baseline: {exc}", file=sys.stderr)
        return 2
    try:
        after = load_config(args.after)
    except ConfigError as exc:
        print(f"proposed: {exc}", file=sys.stderr)
        return 2
    result = review(before, after)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        summary = result["summary"]
        print("MCP CONFIG REVIEW | local static comparison")
        print("  " + "  ".join(f"{key}: {value}" for key, value in summary.items()))
        for entry in result["entries"]:
            print(f"Server {entry['server']:03d}: {entry['status'].upper()}")
            if entry["changed_fields"]:
                print("  Changed categories: " + ", ".join(entry["changed_fields"]))
            if entry["flags_after"]:
                print("  Review flags: " + ", ".join(entry["flags_after"]))
            if entry["new_flags"]:
                print("  Newly flagged: " + ", ".join(entry["new_flags"]))
        print("No config values or names included. Static review only; not a safety certification.")
    return int(needs_review(result))


if __name__ == "__main__":
    raise SystemExit(main())
