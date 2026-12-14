"""Git plumbing. Everything that can be done with plain git is done with git:
no API token, no rate limits, works on GitHub, GitLab, Gitea, cgit..."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

CACHE = Path(os.environ.get("FORKGAP_CACHE", Path.home() / ".cache" / "forkgap"))
RELEASE_BRANCH = re.compile(
    r"^(release|stable|support|maint|lts|v?\d+(\.\d+)*(\.x)?$|PHP-\d|branch-\d|\d+\.\d+-stable)", re.IGNORECASE
)


_VERSION = re.compile(r"(?:^|[^\d])(\d+)(?:\.(\d+))?(?:\.\d+)*")
_PRERELEASE = re.compile(r"(alpha|beta|rc|pre|dev|snapshot)", re.IGNORECASE)


class GitError(RuntimeError):
    pass


def _git(*args: str, cwd: Path | None = None, check: bool = True, timeout: int = 600) -> str:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="true")
    p = subprocess.run(
        ["git", "-c", "safe.directory=*", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        errors="replace",
    )
    if check and p.returncode != 0:
        raise GitError(f"git {' '.join(args[:3])}: {p.stderr.strip()[:300]}")
    return p.stdout


def normalize_repo_url(repo: str) -> str:
    repo = repo.strip()
    if re.match(r"^[\w.-]+/[\w.-]+$", repo):
        return f"https://github.com/{repo}"
    return repo.removesuffix(".git").rstrip("/")


@dataclass
class Repo:
    url: str
    path: Path

    @classmethod
    def open(cls, url: str, cache: Path | None = None) -> Repo:
        url = normalize_repo_url(url)
        if Path(url).is_dir():
            return cls(url, Path(url))
        cache = cache or CACHE
        key = hashlib.sha1(url.encode()).hexdigest()[:12]
        name = re.sub(r"[^\w.-]", "_", url.split("://", 1)[-1])[-60:]
        path = cache / f"{name}-{key}.git"
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            _git("clone", "--bare", "--filter=blob:none", "--quiet", url, str(path))
        return cls(url, path)

    # -- reads ---------------------------------------------------------------
    def has_commit(self, sha: str) -> bool:
        return (
            subprocess.run(
                ["git", "-c", "safe.directory=*", "cat-file", "-e", f"{sha}^{{commit}}"],
                cwd=self.path,
                capture_output=True,
            ).returncode
            == 0
        )

    def ensure_commit(self, sha: str) -> None:
        if not self.has_commit(sha):
            _git("fetch", "--quiet", "--filter=blob:none", "origin", sha, cwd=self.path, check=False)
        if not self.has_commit(sha):
            raise GitError(f"commit {sha} not found in {self.url}")

    def show_patch(self, sha: str) -> str:
        self.ensure_commit(sha)
        return _git("show", "--format=", "--no-color", "--unified=3", "--no-ext-diff", sha, cwd=self.path)

    def commit_time(self, sha: str) -> int:
        return int(_git("show", "-s", "--format=%ct", sha, cwd=self.path).strip() or 0)

    def file_at(self, ref: str, path: str) -> str | None:
        p = subprocess.run(
            ["git", "-c", "safe.directory=*", "show", f"{ref}:{path}"],
            cwd=self.path,
            capture_output=True,
            text=True,
            errors="replace",
        )
        return p.stdout if p.returncode == 0 else None

    def is_ancestor(self, sha: str, ref: str) -> bool:
        return (
            subprocess.run(
                ["git", "-c", "safe.directory=*", "merge-base", "--is-ancestor", sha, ref],
                cwd=self.path,
                capture_output=True,
            ).returncode
            == 0
        )

    def refs(self) -> dict[str, str]:
        out = _git("for-each-ref", "--format=%(refname) %(objectname)", "refs/heads", "refs/tags", cwd=self.path)
        return {name: sha for name, sha in (ln.split() for ln in out.splitlines() if ln.strip())}

    def release_branches(self) -> list[str]:
        return sorted(
            r
            for r in self.refs()
            if r.startswith("refs/heads/") and RELEASE_BRANCH.match(r.removeprefix("refs/heads/"))
        )

    def default_branch(self) -> str:
        head = _git("symbolic-ref", "HEAD", cwd=self.path, check=False).strip()
        return head or "refs/heads/main"

    def recent_tags(self, n: int) -> list[str]:
        """Newest tag of each release line (major.minor), newest lines first.

        Old release lines are where backports get forgotten, so one tag per line
        tells more than the n newest tags of the current line.
        """
        out = _git("for-each-ref", "--sort=-creatordate", "--format=%(refname)", "refs/tags", cwd=self.path)
        tags = [ln for ln in out.splitlines() if ln]
        lines: dict[str, str] = {}
        for t in tags:
            m = _VERSION.search(t.removeprefix("refs/tags/"))
            if not m or _PRERELEASE.search(t):
                continue
            key = f"{m.group(1)}.{m.group(2) or 0}"
            lines.setdefault(key, t)
        picked = list(lines.values())[:n]
        return picked or tags[:n]

    def ref_time(self, ref: str) -> int:
        out = _git("log", "-1", "--format=%ct", ref, cwd=self.path, check=False).strip()
        return int(out) if out.isdigit() else 0

    def fetch_remote_head(self, url: str, name: str) -> str | None:
        """Fetch another repo's default branch (a fork) into refs/forkgap/<name>.

        The fork is registered as an extra promisor remote, so blobs that only
        exist in the fork are fetched lazily from it, like the upstream ones.
        """
        url = normalize_repo_url(url)
        remote = "fg_" + re.sub(r"[^\w-]", "_", name)[:60]
        _git("remote", "remove", remote, cwd=self.path, check=False)
        _git("remote", "add", remote, url, cwd=self.path)
        _git("config", f"remote.{remote}.promisor", "true", cwd=self.path)
        _git("config", f"remote.{remote}.partialclonefilter", "blob:none", cwd=self.path)
        ref = f"refs/forkgap/{remote}"
        p = subprocess.run(
            [
                "git",
                "-c",
                "safe.directory=*",
                "fetch",
                "--quiet",
                "--filter=blob:none",
                "--no-tags",
                remote,
                f"+HEAD:{ref}",
            ],
            cwd=self.path,
            capture_output=True,
            text=True,
            timeout=600,
            env=dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="true"),
        )
        return ref if p.returncode == 0 else None
