"""CLI entrypoint for ai-precommit-guard (scan, staged diff guard, and hook installer)."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path

from guard import __version__
from guard.scanner import (
    DEFAULT_MAX_FILE_KB,
    SEVERITY_RANK,
    load_ignore_patterns,
    scan_paths,
    scan_staged_diff,
)

HOOK_MARKER = "# managed-by: ai-precommit-guard"


def build_hook_script(*, fail_on: str = "high", max_file_kb: int = DEFAULT_MAX_FILE_KB) -> str:
    """Render a portable POSIX pre-commit git hook script."""
    return (
        "#!/usr/bin/env sh\n"
        f"{HOOK_MARKER}\n"
        "set -eu\n"
        f'exec python3 -m guard.cli scan --staged --fail-on {fail_on} --max-file-kb {max_file_kb}\n'
    )


def install_git_hook(
    repo_root: Path,
    *,
    force: bool = False,
    fail_on: str = "high",
    max_file_kb: int = DEFAULT_MAX_FILE_KB,
) -> Path:
    """Install `.git/hooks/pre-commit` in the given git repository."""
    git_dir = repo_root / ".git"
    if not git_dir.is_dir():
        raise FileNotFoundError(f"Not a git repository (missing .git directory): {repo_root}")

    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"

    if hook_path.exists() and not force:
        existing = hook_path.read_text(encoding="utf-8", errors="ignore")
        if HOOK_MARKER not in existing:
            raise FileExistsError(
                f"Existing pre-commit hook found at {hook_path}. Re-run with --force to overwrite."
            )

    hook_path.write_text(
        build_hook_script(fail_on=fail_on, max_file_kb=max_file_kb),
        encoding="utf-8",
        newline="\n",
    )
    if os.name != "nt":
        mode = hook_path.stat().st_mode
        hook_path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-precommit-guard",
        description="Sub-second git staged-diff pre-commit guard for secrets, .env files, large blobs, and unsafe AI code.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan staged git diff or explicit files/directories")
    scan_p.add_argument("paths", nargs="*", type=Path, help="Files or directories to scan (omit with --staged)")
    scan_p.add_argument(
        "--staged",
        action="store_true",
        help="Inspect git staged files and `git diff --cached` added lines.",
    )
    scan_p.add_argument(
        "--repo",
        type=Path,
        default=Path("."),
        help="Repository root for --staged mode and .ai-precommit-ignore lookup (default: .).",
    )
    scan_p.add_argument(
        "--max-file-kb",
        type=int,
        default=DEFAULT_MAX_FILE_KB,
        help=f"Block files larger than this size in KB (0 disables; default: {DEFAULT_MAX_FILE_KB}).",
    )
    scan_p.add_argument(
        "--ignore-file",
        type=Path,
        default=None,
        help="Path to custom .ai-precommit-ignore file.",
    )
    scan_p.add_argument("--json", action="store_true", dest="as_json", help="Print findings as JSON")
    scan_p.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical"],
        default="high",
        help="Minimum severity that triggers non-zero exit code (default: high).",
    )

    hook_p = sub.add_parser("install-hook", help="Install a native .git/hooks/pre-commit script")
    hook_p.add_argument("--repo", type=Path, default=Path("."), help="Target git repository root (default: .)")
    hook_p.add_argument("--force", action="store_true", help="Overwrite an existing custom pre-commit hook")
    hook_p.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical"],
        default="high",
        help="Minimum severity threshold for the installed hook (default: high).",
    )
    hook_p.add_argument(
        "--max-file-kb",
        type=int,
        default=DEFAULT_MAX_FILE_KB,
        help=f"Max staged file size in KB for the installed hook (default: {DEFAULT_MAX_FILE_KB}).",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "install-hook":
        try:
            hook_path = install_git_hook(
                args.repo.resolve(),
                force=args.force,
                fail_on=args.fail_on,
                max_file_kb=args.max_file_kb,
            )
        except (FileNotFoundError, FileExistsError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(f"Installed ai-precommit-guard hook at: {hook_path}")
        return 0

    repo_root = args.repo.resolve()
    ignore_patterns = load_ignore_patterns(repo_root, args.ignore_file)

    try:
        if args.staged or not args.paths:
            findings = scan_staged_diff(
                repo_root,
                max_file_kb=args.max_file_kb,
                ignore_patterns=ignore_patterns,
            )
        else:
            findings = scan_paths(
                args.paths,
                max_file_kb=args.max_file_kb,
                ignore_patterns=ignore_patterns,
                repo_root=repo_root,
            )
    except (RuntimeError, FileNotFoundError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps({"count": len(findings), "findings": findings}, indent=2))
    else:
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['rule_id']} {f['file']}:{f['line']} - {f['message']}")
            if f.get("snippet"):
                print(f"  Match: {f['snippet']}")
            if f.get("remediation"):
                print(f"  Fix:   {f['remediation']}")
        if not findings:
            print("OK: No secrets, blocked files, or unsafe AI-code patterns detected.")

    threshold = SEVERITY_RANK[args.fail_on]
    should_fail = any(SEVERITY_RANK[f["severity"]] >= threshold for f in findings)
    return 1 if should_fail else 0


if __name__ == "__main__":
    sys.exit(main())
