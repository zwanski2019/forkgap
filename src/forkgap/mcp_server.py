"""MCP server: one-day hunting in forks, branches and vendored copies."""

from __future__ import annotations

import json

from .gitops import Repo
from .report import markdown
from .scan import build_signatures, scan, scan_local
from .sources import lookup

try:  # MCP Python SDK v2
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # pragma: no cover - SDK v1
    from mcp.server.fastmcp import FastMCP as _Server  # type: ignore[no-redef]

from . import __version__

_VERSION = {"version": __version__} if _Server.__name__ == "MCPServer" else {}

server = _Server(
    "forkgap",
    instructions=(
        "forkgap finds where a security fix never arrived. Use fix_reach with a CVE/GHSA id or owner/repo@sha. "
        "A 'vulnerable' fork or copy is a lead, not a confirmed bug: reproduce it before reporting, and report "
        "to the fork's owner (or its bug bounty program), never by opening public issues with exploit details."
    ),
    **_VERSION,
)


@server.tool()
def fix_reach(vuln: str, forks: int = 20, tags: int = 5, vendored: bool = False) -> str:
    """Check release branches, recent tags, the top forks and (optionally) vendored copies for a fix.

    vuln: CVE-/GHSA-/OSV id, owner/repo@sha or a commit URL.
    """
    return markdown(scan(lookup(vuln), tags=tags, forks=forks, vendored=vendored))


@server.tool()
def fix_signature(vuln: str) -> str:
    """Show the removed/added/context lines that identify the fix, per file."""
    fix = lookup(vuln)
    sigs = build_signatures(Repo.open(fix.repo), fix.commits)
    return json.dumps({"repo": fix.repo, "commits": fix.commits, "files": [vars(s) for s in sigs]}, indent=2)


@server.tool()
def scan_directory(vuln: str, path: str) -> str:
    """Find vendored copies of the fixed files under a local directory and say if each is patched."""
    fix = lookup(vuln)
    sigs = build_signatures(Repo.open(fix.repo), fix.commits)
    return json.dumps([r.to_dict() for r in scan_local(sigs, path)], indent=2)


def main() -> None:  # pragma: no cover
    server.run()
