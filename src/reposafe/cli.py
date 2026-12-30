"""Command-line interface for RepoSafe."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from reposafe import __version__
from reposafe.clone import CloneError, looks_like_git_url, shallow_clone
from reposafe.report import RENDERERS
from reposafe.scanner import scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reposafe",
        description=(
            "Read-only safety checker for unfamiliar repositories. "
            "Never executes, imports, builds, or installs target code."
        ),
    )
    parser.add_argument("--version", action="version", version=f"reposafe {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a local path or git URL")
    scan.add_argument("target", help="Local path or git URL")
    scan.add_argument(
        "--format",
        choices=("text", "md", "html", "json"),
        default="text",
        help="Report format (default: text)",
    )
    scan.add_argument("--out", help="Write the report to FILE instead of stdout")
    scan.add_argument(
        "--skills",
        action="store_true",
        help="Also scan agent skill folders and MCP config files",
    )
    scan.add_argument(
        "--fail-on",
        choices=("review", "block"),
        help="Exit non-zero on REVIEW or DO NOT RUN (review) or only DO NOT RUN (block)",
    )
    return parser


def _exit_code(verdict: str, fail_on: str | None) -> int:
    if fail_on == "block" and verdict == "DO NOT RUN":
        return 2
    if fail_on == "review" and verdict in {"REVIEW", "DO NOT RUN"}:
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command != "scan":
        parser.error("unknown command")

    tmp = None
    display = args.target
    try:
        if looks_like_git_url(args.target):
            local, tmp = shallow_clone(args.target)
        else:
            local = Path(args.target)
            if not local.exists():
                print(f"reposafe: target not found: {args.target}", file=sys.stderr)
                return 1

        result = scan_path(local, skills=args.skills, display_target=display)
        report = RENDERERS[args.format](result)
        if args.out:
            Path(args.out).write_text(report, encoding="utf-8")
        else:
            sys.stdout.write(report)
        return _exit_code(result.verdict, args.fail_on)
    except CloneError as exc:
        print(f"reposafe: clone failed: {exc}", file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"reposafe: {exc}", file=sys.stderr)
        return 1
    finally:
        if tmp is not None:
            tmp.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
