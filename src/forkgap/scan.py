"""Find every place a fix did not reach: release branches, tags, forks, vendored copies."""

from __future__ import annotations

import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .github_api import code_search, github_slug, top_forks
from .gitops import Repo
from .signature import MISSING, PATCHED, UNKNOWN, VULNERABLE, FileSignature, combine, distinctive_line, parse_patch
from .sources import Fix


@dataclass
class Result:
    kind: str  # branch | tag | fork | vendored | local
    name: str
    url: str
    verdict: str
    evidence: str  # ancestry | content
    files: list[dict] = field(default_factory=list)
    stars: int | None = None
    last_push: str | None = None
    after_fix: bool | None = None  # had commits after the fix landed upstream
    priority: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Report:
    fix: Fix
    fix_time: int
    signatures: list[FileSignature]
    results: list[Result] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def gaps(self) -> list[Result]:
        return sorted(
            (r for r in self.results if r.verdict in (VULNERABLE, "partial")), key=lambda r: r.priority, reverse=True
        )

    def to_dict(self) -> dict:
        return {
            "vuln": self.fix.vuln_id,
            "aliases": self.fix.aliases,
            "repo": self.fix.repo,
            "fix_commits": self.fix.commits,
            "fix_time": self.fix_time,
            "files": [s.path for s in self.signatures],
            "notes": self.notes,
            "results": [r.to_dict() for r in self.results],
        }


def build_signatures(repo: Repo, commits: list[str], include_tests: bool = False) -> list[FileSignature]:
    sigs: dict[str, FileSignature] = {}
    for sha in commits:
        for s in parse_patch(repo.show_patch(sha), include_tests):
            if s.path in sigs:
                base = sigs[s.path]
                base.added += [x for x in s.added if x not in base.added]
                base.removed += [x for x in s.removed if x not in base.removed]
                base.context += [x for x in s.context if x not in base.context]
            else:
                sigs[s.path] = s
    return list(sigs.values())


def assess_ref(repo: Repo, ref: str, sigs: list[FileSignature], commits: list[str]) -> tuple[str, str, list[dict]]:
    if commits and all(repo.is_ancestor(c, ref) for c in commits):
        return PATCHED, "ancestry", []
    fvs = [s.assess(repo.file_at(ref, s.path)) for s in sigs]
    return combine(fvs), "content", [asdict(v) for v in fvs]


def assess_content(sigs: list[FileSignature], fetch) -> tuple[str, list[dict]]:
    fvs = [s.assess(fetch(s.path)) for s in sigs]
    return combine(fvs), [asdict(v) for v in fvs]


def _priority(verdict: str, stars: int | None, after_fix: bool | None) -> float:
    if verdict not in (VULNERABLE, "partial"):
        return 0.0
    p = 10.0 if verdict == VULNERABLE else 4.0
    p += min((stars or 0), 50_000) ** 0.5
    if after_fix:
        p *= 2  # maintained after the fix landed, yet never pulled it: the interesting ones
    return round(p, 2)


def scan(
    fix: Fix,
    *,
    branches: bool = True,
    tags: int = 5,
    forks: int = 0,
    fork_urls: list[str] | None = None,
    vendored: bool = False,
    extra_refs: list[str] | None = None,
    include_tests: bool = False,
    progress=None,
) -> Report:
    say = progress or (lambda *_: None)
    repo = Repo.open(fix.repo)
    say(f"upstream {fix.repo}: fix {', '.join(c[:10] for c in fix.commits)}")
    sigs = build_signatures(repo, fix.commits, include_tests)
    fix_time = max(repo.commit_time(c) for c in fix.commits)
    report = Report(fix, fix_time, sigs)
    if not sigs:
        report.notes.append("fix touches only tests/docs (or nothing significant); nothing to look for")
        return report

    refs: list[tuple[str, str]] = []
    if branches:
        refs += [("branch", r) for r in repo.release_branches()]
        refs.append(("branch", repo.default_branch()))
    if tags:
        refs += [("tag", r) for r in repo.recent_tags(tags)]
    for r in extra_refs or []:
        full = (
            r
            if r.startswith("refs/")
            else next((x for x in (f"refs/tags/{r}", f"refs/heads/{r}") if x in repo.refs()), r)
        )
        refs.append(("tag" if full.startswith("refs/tags/") else "branch", full))
    seen = set()
    for kind, ref in refs:
        if ref in seen:
            continue
        seen.add(ref)
        verdict, ev, files = assess_ref(repo, ref, sigs, fix.commits)
        after = repo.ref_time(ref) > fix_time
        short = ref.split("/", 2)[-1]
        report.results.append(
            Result(
                kind,
                short,
                f"{fix.repo}/tree/{short}",
                verdict,
                ev,
                files,
                after_fix=after,
                priority=_priority(verdict, None, after),
            )
        )

    targets: list[tuple[str, str, int | None, str | None]] = [(u, u, None, None) for u in (fork_urls or [])]
    slug = github_slug(fix.repo)
    if forks and slug:
        try:
            for f in top_forks(slug, forks):
                targets.append((f["full_name"], f["html_url"], f.get("stargazers_count"), f.get("pushed_at")))
        except Exception as e:  # noqa: BLE001
            report.notes.append(f"fork listing failed ({e}); pass forks with --fork URL")
    elif forks:
        report.notes.append("fork listing needs a GitHub repo; pass forks with --fork URL")
    for name, url, stars, pushed in targets:
        say(f"fork {name}")
        ref = repo.fetch_remote_head(url, name)
        if ref is None:
            report.results.append(Result("fork", name, url, UNKNOWN, "unreachable", stars=stars, last_push=pushed))
            continue
        verdict, ev, files = assess_ref(repo, ref, sigs, fix.commits)
        after = repo.ref_time(ref) > fix_time
        report.results.append(
            Result("fork", name, url, verdict, ev, files, stars, pushed, after, _priority(verdict, stars, after))
        )

    if vendored:
        needle = distinctive_line(sigs)
        if not needle:
            report.notes.append("no distinctive line to search for vendored copies")
        else:
            say(f"code search: {needle[:60]}")
            try:
                hits = code_search(needle)
            except Exception as e:  # noqa: BLE001
                hits = []
                report.notes.append(f"code search failed ({e}); it needs a logged-in gh or GITHUB_TOKEN")
            upstream = (slug or "").lower()
            for h in hits:
                if h["repo"].lower() == upstream:
                    continue
                cand = [sg for sg in sigs if Path(sg.path).name == Path(h["path"]).name] or sigs[:1]
                content = raw_file(h["repo"], h["path"])
                fv = cand[0].assess(content)
                report.results.append(
                    Result(
                        "vendored",
                        f"{h['repo']}:{h['path']}",
                        h["url"],
                        fv.verdict,
                        "code-search + content",
                        [asdict(fv)],
                        priority=_priority(fv.verdict, None, None),
                    )
                )
    return report


def scan_local(sigs: list[FileSignature], root: str | os.PathLike, max_files: int = 200_000) -> list[Result]:
    """Look for vendored copies of the fixed files inside a local tree."""
    root = Path(root)
    by_name: dict[str, list[FileSignature]] = {}
    for s in sigs:
        by_name.setdefault(Path(s.path).name, []).append(s)
    results: list[Result] = []
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        # node_modules is walked on purpose: vendored npm packages are exactly the copies we are looking for.
        dirnames[:] = [d for d in dirnames if d not in (".git", ".venv", "__pycache__")]
        for fn in filenames:
            n += 1
            if n > max_files:
                return results
            for s in by_name.get(fn, []):
                p = Path(dirpath) / fn
                try:
                    content = p.read_text(errors="replace")
                except OSError:
                    continue
                v = s.assess(content)
                if v.verdict != MISSING:
                    results.append(
                        Result(
                            "local",
                            str(p.relative_to(root)),
                            str(p),
                            v.verdict,
                            "content",
                            [asdict(v)],
                            priority=_priority(v.verdict, None, None),
                        )
                    )
    return results


def raw_file(slug: str, path: str) -> str | None:
    import urllib.request

    url = f"https://raw.githubusercontent.com/{slug}/HEAD/{path}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "forkgap"}), timeout=30) as r:
            return r.read(5_000_000).decode(errors="replace")
    except Exception:  # noqa: BLE001
        return None


def now() -> int:  # pragma: no cover
    return int(time.time())
