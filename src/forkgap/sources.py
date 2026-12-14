"""Find the fix commit(s) for a vulnerability id (CVE, GHSA, OSV, PYSEC, GO...)."""

from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass, field

from .github_api import gh_json
from .gitops import normalize_repo_url

UA = "forkgap (+https://github.com/zwanski2019/forkgap)"
COMMIT_URL = re.compile(
    r"https?://(github\.com|gitlab\.com|bitbucket\.org)/([^/\s]+/[^/\s]+?)(?:\.git)?/(?:-/)?commits?/([0-9a-f]{7,40})",
    re.IGNORECASE,
)


@dataclass
class Fix:
    vuln_id: str
    repo: str
    commits: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    summary: str = ""


def parse_spec(spec: str) -> Fix | None:
    """``owner/repo@sha`` or ``https://github.com/o/r/commit/sha`` -> Fix."""
    m = COMMIT_URL.search(spec)
    if m:
        return Fix(spec, f"https://{m.group(1).lower()}/{m.group(2)}", [m.group(3)])
    if "@" in spec and not spec.upper().startswith(("CVE-", "GHSA-")):
        repo, _, sha = spec.rpartition("@")
        shas = [s for s in re.split(r"[,+]", sha) if re.fullmatch(r"[0-9a-f]{7,40}", s)]
        if repo and shas:
            return Fix(spec, normalize_repo_url(repo), shas)
    return None


def from_osv_record(rec: dict) -> Fix | None:
    repos: dict[str, list[str]] = {}
    for aff in rec.get("affected", []):
        for rg in aff.get("ranges", []):
            if rg.get("type") == "GIT" and rg.get("repo"):
                for ev in rg.get("events", []):
                    if ev.get("fixed"):
                        repos.setdefault(rg["repo"].removesuffix(".git"), []).append(ev["fixed"])
    for ref in rec.get("references", []):
        m = COMMIT_URL.search(ref.get("url", ""))
        if m and ref.get("type", "FIX") in ("FIX", "WEB", "PACKAGE", "ARTICLE"):
            repos.setdefault(f"https://{m.group(1).lower()}/{m.group(2)}", []).append(m.group(3))
    if not repos:
        return None
    # The repo with the most fix commits is almost always the upstream project.
    repo, commits = max(repos.items(), key=lambda kv: len(kv[1]))
    return Fix(
        rec.get("id", ""),
        repo,
        list(dict.fromkeys(commits)),
        rec.get("aliases", []),
        rec.get("summary") or (rec.get("details") or "")[:200],
    )


def from_ghsa(advisory: dict) -> Fix | None:
    refs = advisory.get("references") or []
    urls = [r if isinstance(r, str) else r.get("url", "") for r in refs]
    commits: dict[str, list[str]] = {}
    for u in urls:
        m = COMMIT_URL.search(u)
        if m:
            commits.setdefault(f"https://{m.group(1).lower()}/{m.group(2)}", []).append(m.group(3))
    if not commits:
        return None
    repo, shas = max(commits.items(), key=lambda kv: len(kv[1]))
    return Fix(
        advisory.get("ghsa_id", ""),
        repo,
        list(dict.fromkeys(shas)),
        [advisory.get("cve_id")] if advisory.get("cve_id") else [],
        advisory.get("summary", ""),
    )


def lookup(vuln_id: str) -> Fix:
    spec = parse_spec(vuln_id)
    if spec:
        return spec
    errors = []
    try:
        req = urllib.request.Request(f"https://api.osv.dev/v1/vulns/{vuln_id}", headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=30) as r:
            fix = from_osv_record(json.loads(r.read()))
        if fix:
            return fix
        errors.append("OSV record has no fix commit")
    except Exception as e:  # noqa: BLE001
        errors.append(f"OSV: {e}")
    if vuln_id.upper().startswith(("GHSA-", "CVE-")):
        try:
            if vuln_id.upper().startswith("GHSA-"):
                adv = gh_json(f"advisories/{vuln_id}")
            else:
                res = gh_json(f"advisories?cve_id={vuln_id}")
                adv = res[0] if res else {}
            fix = from_ghsa(adv) if adv else None
            if fix:
                return fix
            errors.append("GitHub advisory has no fix commit")
        except Exception as e:  # noqa: BLE001
            errors.append(f"GitHub: {e}")
    raise LookupError(
        f"no fix commit found for {vuln_id} ({'; '.join(errors)}). Pass it directly: owner/repo@<fix-sha>"
    )
