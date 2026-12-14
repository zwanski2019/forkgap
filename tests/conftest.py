import os
import subprocess
from pathlib import Path

import pytest

ENV = dict(
    os.environ,
    GIT_AUTHOR_NAME="t",
    GIT_AUTHOR_EMAIL="t@t",
    GIT_COMMITTER_NAME="t",
    GIT_COMMITTER_EMAIL="t@t",
    GIT_CONFIG_GLOBAL="/dev/null",
)

VULN = """#include <string.h>
int parse_header(char *dst, const char *src, size_t len) {
    char buf[64];
    size_t n = len;
    memcpy(buf, src, n);
    buf[n] = 0;
    return copy_out(dst, buf);
}
"""
FIXED = """#include <string.h>
int parse_header(char *dst, const char *src, size_t len) {
    char buf[64];
    size_t n = len;
    if (n >= sizeof(buf)) return -1;
    memcpy(buf, src, n);
    buf[n] = 0;
    return copy_out(dst, buf);
}
"""


_CLOCK = [1_700_000_000]


def git(cwd, *args):
    _CLOCK[0] += 60
    env = dict(ENV, GIT_AUTHOR_DATE=f"{_CLOCK[0]} +0000", GIT_COMMITTER_DATE=f"{_CLOCK[0]} +0000")
    return subprocess.run(
        ["git", "-c", "safe.directory=*", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True
    ).stdout.strip()


def commit(repo: Path, files: dict, msg: str) -> str:
    for name, content in files.items():
        p = repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", msg)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def world(tmp_path, monkeypatch):
    """upstream with a fix on main, an unfixed release branch, a cherry-picked
    release branch, an unfixed fork and a fixed fork."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    for k in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
        monkeypatch.setenv(k, ENV[k])
    up = tmp_path / "upstream"
    up.mkdir()
    git(up, "init", "-q", "-b", "main")
    commit(up, {"src/parse.c": VULN, "README.md": "x"}, "init")
    git(up, "tag", "v1.0.0")
    git(up, "branch", "release-1.x")
    git(up, "branch", "stable-2")
    fix = commit(up, {"src/parse.c": FIXED, "tests/test_parse.c": "assert(1);"}, "fix overflow")
    git(up, "tag", "v1.1.0")
    # cherry-pick by hand on stable-2 (different sha, same content)
    git(up, "checkout", "-q", "stable-2")
    commit(up, {"src/parse.c": FIXED.replace("return -1;", "return -1; ")}, "backport fix")
    git(up, "tag", "v2.0.1")
    git(up, "checkout", "-q", "release-1.x")
    commit(up, {"src/other.c": "int other(void) { return 0; }"}, "unrelated change after fix")
    git(up, "checkout", "-q", "main")

    fork_bad = tmp_path / "fork-bad"
    git(tmp_path, "clone", "-q", "--no-local", str(up), str(fork_bad))
    git(fork_bad, "checkout", "-q", "-B", "main", "v1.0.0")
    commit(fork_bad, {"src/feature.c": "int feature(void) { return 42; }"}, "fork feature")

    fork_good = tmp_path / "fork-good"
    git(tmp_path, "clone", "-q", "--no-local", str(up), str(fork_good))
    return {"up": up, "fix": fix, "bad": fork_bad, "good": fork_good, "tmp": tmp_path}
