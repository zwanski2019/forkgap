# Changelog

## Unreleased

### Added

- CONTRIBUTING.md, issue forms, pull request template and a social preview image.

### Fixed

- `forkgap local` / `scan_directory` now look inside `node_modules`, so vendored npm packages are found. Before, they were skipped and the scan reported no copies.

## 0.2.0 (2026-12-20)

### Added

- `examples/github-action.yml`: a nightly CI check that the fixes you track reached your vendored code.
- One-line install with `uvx` / `uv tool install` / `pipx`, straight from git.
- Copy-paste MCP setup for Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, Codex and Gemini CLI.
- The Claude Code plugin now starts the MCP server too (plugin `.mcp.json`).
- `python -m forkgap` works.
- `server.json` for the official MCP Registry.
- Demo GIF recorded from real output, badges, SECURITY.md.

### Changed

- The MCP SDK is now a regular dependency, so `forkgap mcp` works right after install.

## 0.1.0 (2026-12-14)

First release. Finds release branches, tags, forks and vendored copies that never got a security fix. CLI, MCP server and Claude Code skill.
