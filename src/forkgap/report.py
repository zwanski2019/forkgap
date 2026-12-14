"""Human-readable output."""

from __future__ import annotations

import datetime as dt

from .scan import Report, Result

ICON = {"patched": "ok ", "vulnerable": "GAP", "partial": "~~ ", "unknown": "?? ", "missing": "-- "}


def _when(ts: int) -> str:
    return dt.datetime.fromtimestamp(ts, dt.UTC).strftime("%Y-%m-%d") if ts else "?"


def text(report: Report) -> str:
    f = report.fix
    lines = [
        f"{f.vuln_id}  {' '.join(a for a in f.aliases if a)}".rstrip(),
        f"upstream {f.repo}  fix {', '.join(c[:12] for c in f.commits)}  ({_when(report.fix_time)})",
        f"signature: {len(report.signatures)} file(s): {', '.join(s.path for s in report.signatures)}",
        "",
    ]
    for r in sorted(report.results, key=lambda r: (-r.priority, r.kind, r.name)):
        lines.append(_row(r))
    gaps = report.gaps
    lines += [
        "",
        f"{len(gaps)} place(s) where the fix did not arrive." if gaps else "the fix reached everything checked.",
    ]
    lines += [f"note: {n}" for n in report.notes]
    return "\n".join(lines)


def _row(r: Result) -> str:
    extra = []
    if r.stars is not None:
        extra.append(f"{r.stars}*")
    if r.after_fix:
        extra.append("active after fix")
    if r.evidence:
        extra.append(r.evidence)
    return f"[{ICON.get(r.verdict, '?? ')}] {r.kind:8} {r.name:40} {r.verdict:10} {', '.join(extra)}"


def markdown(report: Report) -> str:
    f = report.fix
    out = [
        f"# forkgap: {f.vuln_id}",
        "",
        f"- Upstream: {f.repo}",
        f"- Fix: {', '.join('`' + c[:12] + '`' for c in f.commits)} ({_when(report.fix_time)})",
        f"- Files: {', '.join('`' + s.path + '`' for s in report.signatures)}",
        "",
        "| | where | kind | verdict | evidence | stars | active after fix |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in sorted(report.results, key=lambda r: (-r.priority, r.kind, r.name)):
        out.append(
            f"| {ICON.get(r.verdict, '')} | [{r.name}]({r.url}) | {r.kind} | **{r.verdict}** | {r.evidence} | "
            f"{'' if r.stars is None else r.stars} | {'yes' if r.after_fix else ''} |"
        )
    if report.notes:
        out += ["", *[f"> {n}" for n in report.notes]]
    return "\n".join(out) + "\n"
