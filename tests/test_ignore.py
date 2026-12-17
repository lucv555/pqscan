import shutil
from pathlib import Path

from typer.testing import CliRunner

from pqscan import ignore
from pqscan.cli import app
from pqscan.model import Finding
from pqscan.pipeline import scan_code_target

DEMO = Path(__file__).parent / "fixtures" / "demo-repo"


def _f(loc, alg="MD5", regra="PY007", ctx="x = 1"):
    return Finding(source="code", location=loc, algorithm=alg, primitive="hash", context=ctx, extra={"regra": regra})


def test_regras():
    r = ignore.parse("# comentário\ntests/**\nregra:JS002\nalg:MD5@scripts/*\nid:abcdefabcdef\n")
    base = "repo"
    assert ignore.is_ignored(_f("repo/tests/a.py:1"), r, base)
    assert ignore.is_ignored(_f("repo/src/a.js:1", regra="JS002"), r, base)
    assert ignore.is_ignored(_f("repo/scripts/x.py:3"), r, base)
    assert not ignore.is_ignored(_f("repo/scripts/x.py:3", alg="SHA-1"), r, base)
    assert not ignore.is_ignored(_f("repo/src/a.py:1"), r, base)
    f = _f("repo/src/b.py:9")
    assert ignore.is_ignored(f, ignore.parse(f"id:{f.id}"), base)


def test_comentario_na_linha():
    assert ignore.is_ignored(_f("r/a.py:1", ctx="h = hashlib.md5(x)  # pqscan:ignorar checksum"), ignore.Regras(), "r")


def test_pipeline_e_comando(tmp_path):
    repo = tmp_path / "demo-repo"
    shutil.copytree(DEMO, repo)
    todos, n0 = scan_code_target(str(repo))
    assert n0 == 0
    alvo = [f for f in todos if f.algorithm == "MD5" and "legado.ts" in f.location][0]
    r = CliRunner().invoke(app, ["ignorar", alvo.id, "--pasta", str(repo), "-m", "teste"])
    assert r.exit_code == 0, r.output
    (repo / ".pqscanignore").write_text((repo / ".pqscanignore").read_text(encoding="utf-8") + "csharp/\n", encoding="utf-8")
    fs, n = scan_code_target(str(repo))
    assert alvo.id not in {f.id for f in fs}
    assert not any("/csharp/" in f.location for f in fs)
    assert n == 1 + sum(1 for f in todos if "/csharp/" in f.location)
    assert CliRunner().invoke(app, ["ignorar", "xyz"]).exit_code == 1
