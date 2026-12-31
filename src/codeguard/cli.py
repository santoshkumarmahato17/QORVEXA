"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from codeguard.audit.runner import run_audit
from codeguard.context.inventory import inventory_project
from codeguard.reporting.render import render_json, render_markdown


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="codeguard", description="Evidence-led local software project auditing")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="run read-only static analysis")
    scan.add_argument("root", nargs="?", default=".", help="project root (default: current directory)")
    scan.add_argument("--format", choices=("markdown", "json"), default="markdown")
    scan.add_argument("--output", help="write report to a path outside the audited project; stdout is default")
    inventory = sub.add_parser("inventory", help="print local project inventory as JSON")
    inventory.add_argument("root", nargs="?", default=".")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "inventory":
            print(json.dumps(inventory_project(args.root).to_dict(), indent=2, ensure_ascii=False))
            return 0
        report = run_audit(args.root)
        rendered = render_json(report) if args.format == "json" else render_markdown(report)
        if args.output:
            output = Path(args.output).expanduser().resolve()
            try:
                output.relative_to(Path(report.project_root).resolve())
            except ValueError:
                pass
            else:
                print("Refusing to write a report inside the audited project.", file=sys.stderr)
                return 2
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")
        return 0
    except (OSError, NotADirectoryError, ValueError) as exc:
        print(f"codeguard: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
