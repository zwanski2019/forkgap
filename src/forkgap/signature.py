"""Patch signatures: what a fixed file looks like versus a vulnerable one.

A fix commit's diff gives three kinds of lines per file:

* removed lines - present in vulnerable code, gone after the fix
* added lines   - the fix itself
* context lines - unchanged code around the change (proves it is the same code)

Checking which of these appear in a copy of the file tells us whether that copy
(a fork, a release branch, a vendored copy) carries the fix, even when the fix
was cherry-picked or re-applied by hand and commit ancestry says nothing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

PATCHED, VULNERABLE, PARTIAL, UNKNOWN, MISSING = "patched", "vulnerable", "partial", "unknown", "missing"

_WS = re.compile(r"\s+")
_TRIVIAL = re.compile(r"^[\s{}()\[\];,]*$|^(//|#|/\*|\*|\*/|--|<!--)")
MIN_LEN = 6


def norm(line: str) -> str:
    return _WS.sub(" ", line.strip())


def significant(line: str) -> bool:
    n = norm(line)
    return (
        len(n) >= MIN_LEN
        and not _TRIVIAL.match(n)
        and n not in {"} else {", "else {", "return;", "break;", "end", "pass"}
    )


@dataclass
class FileSignature:
    path: str
    removed: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    context: list[str] = field(default_factory=list)

    @property
    def usable(self) -> bool:
        return bool(self.added or self.removed)

    def assess(self, content: str | None) -> FileVerdict:
        if content is None:
            return FileVerdict(self.path, MISSING, 0, 0, 0)
        lines = {norm(ln) for ln in content.splitlines()}
        a = _ratio(self.added, lines)
        r = _ratio(self.removed, lines)
        c = _ratio(self.context, lines)
        if self.added and a >= 0.6 and (not self.removed or r <= 0.5 or a >= 0.9):
            v = PATCHED
        elif self.removed and ((r >= 0.6 and a < 0.4) or (r >= 0.3 and a < 0.1)):
            v = VULNERABLE  # vulnerable lines still there and the fix is (almost) entirely absent
        elif not self.removed and a < 0.2 and c >= 0.6:
            v = VULNERABLE  # pure-addition fix (e.g. a bounds check) is absent, surrounding code is there
        elif a >= 0.1 or (self.removed and r >= 0.4):
            v = PARTIAL
        else:
            v = UNKNOWN
        return FileVerdict(self.path, v, a, r, c)


@dataclass
class FileVerdict:
    path: str
    verdict: str
    added_ratio: float
    removed_ratio: float
    context_ratio: float


def _ratio(needles: list[str], hay: set[str]) -> float:
    if not needles:
        return 0.0
    return sum(1 for n in needles if n in hay) / len(needles)


_DIFF_FILE = re.compile(r"^diff --git a/(.+?) b/(.+)$")
SKIP_PATH = re.compile(
    r"(^|/)(tests?|spec|__tests__|testdata|fixtures?|docs?|changelog|news)(/|$)|\.(md|rst|txt|json|lock|ya?ml)$|(^|/)(CHANGELOG|NEWS|UPGRADING)",
    re.IGNORECASE,
)


def parse_patch(diff: str, include_tests: bool = False) -> list[FileSignature]:
    sigs: list[FileSignature] = []
    cur: FileSignature | None = None
    in_hunk = False
    for line in diff.splitlines():
        m = _DIFF_FILE.match(line)
        if m:
            path = m.group(2)
            cur = None if (not include_tests and SKIP_PATH.search(path)) else FileSignature(path)
            if cur is not None:
                sigs.append(cur)
            in_hunk = False
            continue
        if cur is None:
            continue
        if line.startswith("@@"):
            in_hunk = True
            continue
        if not in_hunk or line.startswith(("+++", "---")):
            continue
        body = line[1:]
        if not significant(body):
            continue
        if line.startswith("+"):
            cur.added.append(norm(body))
        elif line.startswith("-"):
            cur.removed.append(norm(body))
        elif line.startswith(" "):
            cur.context.append(norm(body))
    for s in sigs:
        both = set(s.added) & set(s.removed)
        s.added = list(dict.fromkeys(x for x in s.added if x not in both))
        s.removed = list(dict.fromkeys(x for x in s.removed if x not in both))
        s.context = list(dict.fromkeys(x for x in s.context if x not in set(s.added) | set(s.removed)))
    return [s for s in sigs if s.usable]


def combine(verdicts: list[FileVerdict]) -> str:
    vs = {v.verdict for v in verdicts}
    if not vs or vs == {MISSING}:
        return MISSING
    if vs <= {PATCHED, MISSING}:
        return PATCHED
    if VULNERABLE in vs and PATCHED not in vs and PARTIAL not in vs:
        return VULNERABLE
    if VULNERABLE in vs or PARTIAL in vs:
        return PARTIAL
    return UNKNOWN


def distinctive_line(sigs: list[FileSignature]) -> str | None:
    """The longest removed (else context) line: a good code-search needle for copies."""
    cands = [ln for s in sigs for ln in s.removed] or [ln for s in sigs for ln in s.context]
    cands = [c for c in cands if '"' not in c and len(c) <= 120]
    return max(cands, key=len) if cands else None
