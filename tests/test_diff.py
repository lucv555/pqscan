import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from pqscan.cli import app

runner = CliRunner()
DEMO = Path(__file__).parent / "fixtures" / "demo-repo"


def _scan(alvo, out, *extra):
    return runner.invoke(app, ["code", str(alvo), "--out", str(out), "--motor", "regex", *extra])


def test_diff_ignora_deslocamento_e_mostra_so_novos(tmp_path):
    base = tmp_path / "base"
    shutil.copytree(DEMO, base)
    assert _scan(base, tmp_path / "o1").exit_code == 0
    head = tmp_path / "head"
    shutil.copytree(base, head)
    py = next(head.rglob("*.py"))
    py.write_text("# linha nova empurra tudo para baixo\n\n" + py.read_text(encoding="utf-8"), encoding="utf-8")
    (head / "novo.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                  "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n")
    r = _scan(head, tmp_path / "o2", "--comparar-com", str(tmp_path / "o1" / "achados.json"),
              "--falhar-em", "critico", "--resumo-md", str(tmp_path / "resumo.md"))
    assert r.exit_code == 3, r.output
    novos = json.loads((tmp_path / "o2" / "achados.json").read_text(encoding="utf-8"))["achados"]
    assert novos and all(a["location"].startswith("novo.py") or "/novo.py" in a["location"] for a in novos)
    md = (tmp_path / "resumo.md").read_text(encoding="utf-8")
    assert "Bloqueado" in md and "novo.py" in md and "<!-- pqscan-resumo -->" in md


def test_sem_novos_passa(tmp_path):
    assert _scan(DEMO, tmp_path / "o1").exit_code == 0
    r = _scan(DEMO, tmp_path / "o2", "--comparar-com", str(tmp_path / "o1" / "achados.json"),
              "--falhar-em", "ALTO", "--resumo-md", str(tmp_path / "r.md"))
    assert r.exit_code == 0, r.output
    assert "Nenhum uso novo" in (tmp_path / "r.md").read_text(encoding="utf-8")


def test_falhar_em_sem_diff_e_nivel_invalido(tmp_path):
    assert _scan(DEMO, tmp_path / "a", "--falhar-em", "CRITICO").exit_code == 3
    assert _scan(DEMO, tmp_path / "b", "--falhar-em", "XYZ").exit_code == 1
