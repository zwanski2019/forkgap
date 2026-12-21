import json

from forkgap.cli import main as cli
from forkgap.scan import scan, scan_local
from forkgap.sources import Fix, from_ghsa, from_osv_record, parse_spec

from .conftest import VULN


def verdicts(rep):
    return {(r.kind, r.name): (r.verdict, r.evidence) for r in rep.results}


def test_branches_tags_and_forks(world):
    fix = Fix("TEST-1", str(world["up"]), [world["fix"]])
    rep = scan(fix, tags=10, fork_urls=[str(world["bad"]), str(world["good"])])
    v = verdicts(rep)
    assert v[("branch", "main")] == ("patched", "ancestry")
    assert v[("branch", "stable-2")] == ("patched", "content")  # hand backport, new sha
    assert v[("branch", "release-1.x")][0] == "vulnerable"  # forgotten release line
    assert v[("tag", "v1.0.0")][0] == "vulnerable"
    assert v[("fork", str(world["bad"]))][0] == "vulnerable"
    assert v[("fork", str(world["good"]))] == ("patched", "ancestry")
    assert [s.path for s in rep.signatures] == ["src/parse.c"]  # test file ignored
    gaps = rep.gaps
    assert gaps and all(g.verdict == "vulnerable" for g in gaps)
    # maintained after the fix but never pulled it -> ranked first
    assert gaps[0].after_fix is True


def test_scan_local_vendored(world, tmp_path):
    from forkgap.gitops import Repo
    from forkgap.scan import build_signatures

    vendor = tmp_path / "app" / "third_party" / "libparse"
    vendor.mkdir(parents=True)
    (vendor / "parse.c").write_text(VULN)
    sigs = build_signatures(Repo.open(str(world["up"])), [world["fix"]])
    res = scan_local(sigs, tmp_path / "app")
    assert [(r.name, r.verdict) for r in res] == [("third_party/libparse/parse.c", "vulnerable")]


def test_scan_local_finds_copies_in_node_modules(world, tmp_path):
    from forkgap.gitops import Repo
    from forkgap.scan import build_signatures

    pkg = tmp_path / "app" / "node_modules" / "libparse"
    pkg.mkdir(parents=True)
    (pkg / "parse.c").write_text(VULN)
    sigs = build_signatures(Repo.open(str(world["up"])), [world["fix"]])
    res = scan_local(sigs, tmp_path / "app")
    assert [(r.name, r.verdict) for r in res] == [("node_modules/libparse/parse.c", "vulnerable")]


def test_cli_json_and_exit_code(world, capsys, tmp_path):
    spec = f"{world['up']}@{world['fix']}"
    md = tmp_path / "r.md"
    code = cli(["scan", spec, "--json", "-q", "--md", str(md)])
    out = json.loads(capsys.readouterr().out)
    assert code == 1  # gaps found
    assert out["fix_commits"] == [world["fix"]]
    assert "release-1.x" in md.read_text()


def test_parse_spec_forms():
    assert parse_spec("https://github.com/a/b/commit/abcdef1").repo == "https://github.com/a/b"
    f = parse_spec("a/b@abcdef1,1234567")
    assert (f.repo, f.commits) == ("https://github.com/a/b", ["abcdef1", "1234567"])
    assert parse_spec("CVE-2024-1") is None


def test_osv_and_ghsa_records():
    rec = {
        "id": "GHSA-x",
        "aliases": ["CVE-1"],
        "affected": [
            {
                "ranges": [
                    {
                        "type": "GIT",
                        "repo": "https://github.com/o/r.git",
                        "events": [{"introduced": "0"}, {"fixed": "aaaaaaa"}],
                    }
                ]
            }
        ],
        "references": [
            {"type": "FIX", "url": "https://github.com/o/r/commit/bbbbbbb"},
            {"type": "WEB", "url": "https://github.com/other/thing/commit/ccccccc"},
        ],
    }
    f = from_osv_record(rec)
    assert f.repo == "https://github.com/o/r" and f.commits == ["aaaaaaa", "bbbbbbb"]
    adv = {"ghsa_id": "GHSA-y", "cve_id": "CVE-2", "references": ["https://gitlab.com/g/p/-/commit/ddddddd"]}
    g = from_ghsa(adv)
    assert g.repo == "https://gitlab.com/g/p" and g.commits == ["ddddddd"] and g.aliases == ["CVE-2"]
