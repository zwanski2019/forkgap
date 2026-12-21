# Contributing to forkgap

Bug reports, fixes and new detection cases are welcome.

## Dev setup

Python 3.11+.

```bash
git clone https://github.com/zwanski2019/forkgap
cd forkgap
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Before you open a PR

```bash
ruff check src tests
pytest -q
forkgap --help
```

CI runs the same lint and tests on Python 3.11, 3.12 and 3.13.

A change to signature matching needs a test that shows both a vulnerable and a fixed copy being classified correctly.

## Where things live

| Path | What it does |
|---|---|
| `src/forkgap/sources.py` | Resolves a CVE, GHSA or commit to the fix |
| `src/forkgap/signature.py` | Builds the vulnerable/fixed signature from the diff |
| `src/forkgap/scan.py` | Checks branches, tags, forks and vendored copies |
| `src/forkgap/github_api.py`, `gitops.py` | GitHub API and git helpers |
| `src/forkgap/report.py` | Text, JSON and Markdown output |
| `src/forkgap/mcp_server.py` | MCP server |
| `skills/forkgap` | Claude Code skill |

## Ground rules

- One change per PR. Keep the diff small and say how you tested it.
- Tests and fixtures use placeholder targets (`example.com`, `acme`, documentation IP ranges). Never commit real program data, tokens or third-party output.
- Update `CHANGELOG.md` under a new "Unreleased" heading when behaviour or flags change.
- Security issues in forkgap itself go through [private vulnerability reporting](https://github.com/zwanski2019/forkgap/security/advisories/new), not public issues. See [SECURITY.md](SECURITY.md).

By contributing you agree that your work is released under the project's [MIT license](LICENSE).
