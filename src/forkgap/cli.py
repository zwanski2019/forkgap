"""forkgap command line."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .gitops import GitError, Repo
from .report import markdown, text
from .scan import Result, build_signatures, scan, scan_local
from .sources import lookup


def _progress(msg: str) -> None:
    print(f"  .. {msg}", file=sys.stderr)


def cmd_scan(a) -> int:
    fix = lookup(a.vuln)
    if a.repo:
        fix.repo = a.repo
    if a.commit:
        fix.commits = a.commit
    rep = scan(
        fix,
        branches=not a.no_branches,
        tags=a.tags,
        forks=a.forks,
        fork_urls=a.fork,
        vendored=a.vendored,
        extra_refs=a.ref,
        include_tests=a.include_tests,
        progress=None if a.quiet else _progress,
    )
    if a.json:
        print(json.dumps(rep.to_dict(), indent=2))
    else:
        print(text(rep))
    if a.md:
        Path(a.md).write_text(markdown(rep))
        print(f"markdown report -> {a.md}", file=sys.stderr)
    return 1 if rep.gaps else 0


def cmd_local(a) -> int:
    fix = lookup(a.vuln)
    repo = Repo.open(a.repo or fix.repo)
    sigs = build_signatures(repo, a.commit or fix.commits, a.include_tests)
    results = scan_local(sigs, a.path)
    if a.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        for r in sorted(results, key=lambda r: -r.priority):
            print(f"{r.verdict:10} {r.name}")
        if not results:
            print(f"no copies of {', '.join(Path(s.path).name for s in sigs)} found under {a.path}")
    return 1 if any(r.verdict == "vulnerable" for r in results) else 0


def cmd_signature(a) -> int:
    fix = lookup(a.vuln)
    repo = Repo.open(a.repo or fix.repo)
    sigs = build_signatures(repo, a.commit or fix.commits, a.include_tests)
    print(json.dumps({"repo": fix.repo, "commits": fix.commits, "files": [vars(s) for s in sigs]}, indent=2))
    return 0


def cmd_mcp(a) -> int:
    from .mcp_server import main

    main()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="forkgap", description="Find the forks, branches, tags and copies a security fix never reached."
    )
    p.add_argument("--version", action="version", version=f"forkgap {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(s):
        s.add_argument("vuln", help="CVE-/GHSA-/OSV id, owner/repo@sha, or a commit URL")
        s.add_argument("--repo", help="override upstream repo URL")
        s.add_argument("--commit", action="append", help="override fix commit (repeatable)")
        s.add_argument("--include-tests", action="store_true", help="also fingerprint test files")
        s.add_argument("--json", action="store_true")

    s = sub.add_parser("scan", help="check release branches, tags, forks and vendored copies")
    common(s)
    s.add_argument("--forks", type=int, default=0, help="check the top N forks (GitHub; gh or GITHUB_TOKEN)")
    s.add_argument("--fork", action="append", help="check this fork URL (any git host, repeatable)")
    s.add_argument("--tags", type=int, default=5, help="check the N most recent tags (default 5)")
    s.add_argument("--no-branches", action="store_true", help="skip release branches")
    s.add_argument("--ref", action="append", help="also check this upstream branch/tag (repeatable)")
    s.add_argument("--vendored", action="store_true", help="search GitHub code for vendored copies")
    s.add_argument("--md", help="write a markdown report here")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("local", help="find vendored copies of the fixed files in a local tree")
    common(s)
    s.add_argument("path")
    s.set_defaults(fn=cmd_local)

    s = sub.add_parser("signature", help="print the patch signature for a fix")
    common(s)
    s.set_defaults(fn=cmd_signature)

    sub.add_parser("mcp", help="run the MCP server (stdio)").set_defaults(fn=cmd_mcp)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a)
    except (LookupError, GitError, RuntimeError) as e:
        print(f"forkgap: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

__all__ = ["Result", "main"]
