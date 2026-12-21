<!-- mcp-name: io.github.zwanski2019/forkgap -->
# forkgap

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![MCP server](https://img.shields.io/badge/MCP-server-8A2BE2.svg)](#install-in-30-seconds)
[![Claude Code plugin](https://img.shields.io/badge/Claude_Code-plugin-D97757.svg)](#install-in-30-seconds)
[![Release](https://img.shields.io/github/v/release/zwanski2019/forkgap?include_prereleases)](https://github.com/zwanski2019/forkgap/releases)
[![GitHub stars](https://img.shields.io/github/stars/zwanski2019/forkgap?style=social)](https://github.com/zwanski2019/forkgap/stargazers)

**Find every place a security fix never arrived.** Give it a CVE, a GHSA or a fix commit. forkgap checks the project's release branches, the newest tag of each release line, its forks and vendored copies of the fixed files, then tells you which still run the vulnerable code.

A fix landing on `main` doesn't kill the bug. Forks keep shipping old code. Release lines miss the backport. Products vendor a copy of the library and never update it. Research on GitHub forks found **135 high-severity one-day vulnerabilities in popular forks of already-patched projects** ([Did You Forkget It?, arXiv 2511.05097](https://arxiv.org/abs/2511.05097)), but released no tool. This is that tool, open source and usable from the terminal, CI or any MCP-capable agent.

![forkgap finding a tag that never got the tough-cookie fix](docs/demo.gif)

<sub>A live run on the CVE-2023-26136 fix in tough-cookie. v4.1.2 predates the fix, so it is a correctness check, not a new finding.</sub>

## Install in 30 seconds

You need Python 3.11+ and git. [uv](https://docs.astral.sh/uv/) makes everything below a one-liner (`curl -LsSf https://astral.sh/uv/install.sh | sh`).

**Try it without installing**

```bash
uvx --from git+https://github.com/zwanski2019/forkgap forkgap --help
```

**Install the CLI**

```bash
uv tool install git+https://github.com/zwanski2019/forkgap
# or
pipx install git+https://github.com/zwanski2019/forkgap
```

**Claude Code plugin** (skill + MCP server)

```
/plugin marketplace add zwanski2019/forkgap
/plugin install forkgap@forkgap
```

This gives you the one-day hunting skill and the MCP server.

<details>
<summary><b>MCP server for Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, Codex, Gemini CLI</b></summary>

**Claude Code** (MCP only, without the plugin)

```bash
claude mcp add forkgap -- uvx --from git+https://github.com/zwanski2019/forkgap forkgap mcp
```

**Claude Desktop, Cursor, Windsurf, Gemini CLI.** Add this to `claude_desktop_config.json`, `~/.cursor/mcp.json`, `~/.codeium/windsurf/mcp_config.json` or `~/.gemini/settings.json`:

```json
{
  "mcpServers": {
    "forkgap": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/zwanski2019/forkgap",
        "forkgap",
        "mcp"
      ]
    }
  }
}
```

**VS Code** (`.vscode/mcp.json`)

```json
{
  "servers": {
    "forkgap": {
      "type": "stdio",
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/zwanski2019/forkgap",
        "forkgap",
        "mcp"
      ]
    }
  }
}
```

**Codex** (`~/.codex/config.toml`)

```toml
[mcp_servers.forkgap]
command = "uvx"
args = ["--from", "git+https://github.com/zwanski2019/forkgap", "forkgap", "mcp"]
```

If you installed the CLI, `"command": "forkgap", "args": ["mcp"]` works everywhere too.

</details>

**Quickstart**

```bash
forkgap scan CVE-2023-26136                 # release branches + newest tag of each line
forkgap scan CVE-2023-26136 --forks 50      # + the top 50 forks
forkgap local CVE-2023-26136 ./vendor       # vendored copies in your own tree
```

```
$ forkgap scan salesforce/tough-cookie@12d47479 --ref v4.1.2 --ref v2.5.0   # CVE-2023-26136
upstream https://github.com/salesforce/tough-cookie  fix 12d474791bb8  (2023-06-05)
signature: 1 file(s): lib/memstore.js

[GAP] tag      v2.5.0          vulnerable content
[GAP] tag      v4.0.0          vulnerable content
[GAP] tag      v4.1.2          vulnerable content
[ok ] branch   master          patched    active after fix, ancestry
[ok ] tag      v4.1.4          patched    active after fix, ancestry
[ok ] tag      v6.1.1          patched    active after fix, ancestry
...
```

(That run is a correctness demo on a known fix: the old tags predate it.) The full report is in [`examples/`](examples/tough-cookie-CVE-2023-26136.md).

## How it decides

1. **Find the fix.** It reads OSV (GIT ranges + FIX references) or the GitHub advisory for the id, or takes `owner/repo@sha` or a commit URL from you. Any git host works.
2. **Fingerprint the fix.** For each changed source file it keeps the lines the fix *removed* (vulnerable code), the lines it *added* (the fix) and the unchanged *context* around them. Tests, docs and changelogs are ignored.
3. **Check each place**, in two tiers:
   - **ancestry**: the fix commit is in the ref's history, so it's patched (definitive)
   - **content**: otherwise it compares file contents against the fingerprint. This catches hand-made backports and cherry-picks with new SHAs. It also catches fixes that are missing even though the code was moved, and pure-addition fixes such as a bounds check that is absent while the surrounding code is present.
4. **Rank the gaps.** Vulnerable beats partial, then stars, and refs that **kept getting commits after the fix but never pulled it** count double. Those are maintained code with a known bug.

Verdicts: `patched`, `vulnerable`, `partial`, `unknown` (code refactored; read it yourself) and `missing` (file not there).

## Use

```bash
forkgap scan CVE-2023-26136                       # release branches + newest tag of each release line
forkgap scan GHSA-xxxx-xxxx-xxxx --forks 100      # + the top 100 forks (by stars, then recent pushes)
forkgap scan owner/repo@<sha> --fork https://gitlab.com/x/fork --fork https://git.example.org/y/fork
forkgap scan <id> --vendored                      # GitHub code search for copies of the fixed files
forkgap scan <id> --ref 2.4-stable --ref v1.9.3   # any extra upstream branch/tag
forkgap scan <id> --json | --md report.md
forkgap local <id> ./some-product-source          # vendored copies inside a local tree
forkgap signature <id>                            # show the fingerprint
```

`scan` exits 1 when it finds a gap, so it can be one part of a CI gate. **Inspect per-ref verdicts as well as the process exit code:** an `unknown`-only result can exit 0 and does not prove the fix reached every checked copy. Treat `unknown` as unresolved and require manual triage. Run it nightly on the projects you fork or vendor.

### In CI

Copy [`examples/github-action.yml`](examples/github-action.yml) into `.github/workflows/` of a fork or a product that vendors a library. It runs nightly and fails when a fix you track hasn't reached your code.

### MCP tools

`forkgap mcp` exposes `fix_reach`, `fix_signature` and `scan_directory`, so you can ask your agent "did the fix for CVE-2023-26136 reach our fork?" and get the table back. Setup for each client is under [Install](#install-in-30-seconds).

## Use it responsibly

A `vulnerable` fork is a lead. Reproduce it with the upstream PoC or the regression test from the fix commit before you call it a finding. Report it privately to the fork owner: their SECURITY.md, GitHub private vulnerability reporting, or their bug bounty program. Never open a public issue with exploit details.

## Limits

- Matching is line-based on normalised lines. Heavy refactors come back `unknown` on purpose rather than as a guess.
- Fixes spread over several commits work (`owner/repo@sha1,sha2`), but a fix that is only a config or dependency bump has no code to fingerprint.
- Vendored-copy search depends on GitHub code search, which indexes default branches only.

## Interpreting results safely

A `vulnerable` or `partial` result is a prioritization signal, not proof that a deployed product is exploitable. Confirm the exact version and build provenance, inspect the relevant code in context, and use the upstream regression test or a harmless local reproduction. `unknown` means the fingerprint could not establish the state; it must not be silently treated as patched or vulnerable.

Use the tool on repositories and software inventories you are authorized to assess. For third-party forks or vendored copies, report suspected exposure privately to the maintainer or product security contact. Do not publish exploit details before coordinated disclosure.

## Contributing

Useful contributions include fixture repositories for known backports, tests for refactoring and partial-match cases, provider/API resilience, and documentation corrections. Include the advisory identifier, upstream fix reference, sanitized test fixture, expected verdict, and actual output. Never commit private source code or tokens.

## Project discovery

**Suggested GitHub topics:** supply-chain-security, cve, ghsa, vulnerability-management, security-research, python, mcp

For issues, include a minimal reproduction, expected versus actual behavior, relevant version information, and sanitized evidence. Please read the license before reuse or redistribution.

## More tools by @zwanski2019

- [huntleash](https://github.com/zwanski2019/huntleash): scope firewall for AI hacking agents: live bug bounty scope enforced at the hook, the proxy and MCP
- [patchsiblings](https://github.com/zwanski2019/patchsiblings): learn bug patterns from a repo's own security fixes and find the unfixed siblings at HEAD
- [racepwn](https://github.com/zwanski2019/racepwn): HTTP/2 single-packet race condition harness (last-byte sync)
- [ssrfmap](https://github.com/zwanski2019/ssrfmap): blind SSRF detection with Interactsh out-of-band callback correlation
- [subtak](https://github.com/zwanski2019/subtak): subdomain takeover verification scanner
- [routez](https://github.com/zwanski2019/routez): API route fuzzer with a recon playbook engine and web GUI

## License

MIT © Mohamed Zwanski ([@zwanski2019](https://github.com/zwanski2019))
