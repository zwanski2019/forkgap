"""Minimal GitHub REST access: through the `gh` CLI when it is logged in,
otherwise urllib with GITHUB_TOKEN / GH_TOKEN (or anonymous, 60 req/h)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.parse
import urllib.request
from typing import Any

API = "https://api.github.com/"


def gh_json(path: str) -> Any:
    path = path.lstrip("/")
    if shutil.which("gh") and os.environ.get("FORKGAP_NO_GH") != "1":
        p = subprocess.run(
            ["gh", "api", "-H", "Accept: application/vnd.github+json", path],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if p.returncode == 0:
            return json.loads(p.stdout or "null")
        if "auth login" not in p.stderr:
            raise RuntimeError(p.stderr.strip()[:300])
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "forkgap"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(API + path, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def github_slug(url: str) -> str | None:
    if "github.com/" not in url:
        return None
    return url.split("github.com/", 1)[1].strip("/").removesuffix(".git")


def top_forks(slug: str, n: int) -> list[dict]:
    """Most-starred forks, then most recently pushed, up to n."""
    out: list[dict] = []
    for sort in ("stargazers", "newest"):
        page = 1
        while len(out) < n * 2 and page <= 5:
            batch = gh_json(f"repos/{slug}/forks?sort={sort}&per_page=100&page={page}") or []
            out += batch
            if len(batch) < 100:
                break
            page += 1
    seen, uniq = set(), []
    for f in out:
        if f["full_name"] not in seen:
            seen.add(f["full_name"])
            uniq.append(f)
    uniq.sort(key=lambda f: (f.get("stargazers_count", 0), f.get("pushed_at") or ""), reverse=True)
    return uniq[:n]


def code_search(line: str, limit: int = 30) -> list[dict]:
    """Repos that contain a line of code (needs auth). Used to find vendored copies."""
    q = urllib.parse.quote(f'"{line}"')
    res = gh_json(f"search/code?q={q}&per_page={min(limit, 100)}") or {}
    return [
        {"repo": i["repository"]["full_name"], "path": i["path"], "url": i["html_url"]} for i in res.get("items", [])
    ]
