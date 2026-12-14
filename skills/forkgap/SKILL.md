---
name: forkgap
description: Use when hunting one-day vulnerabilities, checking whether a CVE fix reached old release lines, forks or vendored copies, or doing variant analysis from a known fix. Runs forkgap to find every place a security fix never arrived, then guides verification and disclosure.
---

# One-day hunting with forkgap

A fix landing upstream does not mean the bug is gone. Forks keep shipping the old code,
release lines miss backports, and vendored copies of a library sit unpatched in products for years.

## Find the gaps

```bash
forkgap scan CVE-2023-26136 --forks 50 --tags 8 --md report.md
forkgap scan owner/repo@<fix-sha> --fork https://gitlab.com/someone/fork   # any git host
forkgap scan GHSA-xxxx-xxxx-xxxx --vendored    # GitHub code search for copied files (needs gh login)
forkgap local CVE-2023-26136 ./product-source   # vendored copies inside a tree you have
```

Verdicts: `patched` (by ancestry or by content), `vulnerable` (fix absent, vulnerable lines present),
`partial`, `unknown` (code moved or refactored), `missing` (file not there).
Results are ranked: forks with many stars that kept committing after the fix but never pulled it come first.

## Turn a lead into a finding

1. `vulnerable` is a lead. Read the file at that ref and confirm the vulnerable code path is reachable.
2. Reproduce with the upstream PoC or test from the fix commit (`forkgap signature <id>` shows the fix lines).
3. Check who ships it: a fork used in a product, a company with a bug bounty program, a distro package.
4. Report privately: the fork's SECURITY.md, GitHub private vulnerability reporting, or the owner's
   bounty program. Reference the upstream CVE and fix commit. Never open public issues with exploit details.

## Limits

Content matching is line-based. Heavy refactors show as `unknown`, so read those by hand.
Fork listing and code search use the GitHub API (`gh` login or `GITHUB_TOKEN`). Everything else is plain git.
