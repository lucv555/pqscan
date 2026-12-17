import json
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pqscan.cli import app
from pqscan.selo import core

runner = CliRunner()
WEB = Path(__file__).parents[1] / "web" / "verificador"


@pytest.fixture
def cenario(tmp_path):
    doc = tmp_path / "contrato.pdf"
    doc.write_bytes(b"%PDF-1.4 contrato\n" * 50)
    k = core.gerar_chave("José Ação", "Cartório Teste")
    priv, pub = core.salvar_chave(k, tmp_path / "jose", "s3nha")
    selo = core.assinar(doc, core.ler_chave_privada(priv, "s3nha"), "Aprovação")
    return tmp_path, doc, selo, priv, pub


def test_valido_e_com_chave_de_referencia(cenario):
    _, doc, selo, _, pub = cenario
    r = core.verificar(doc, confiar=core.ler_chave_publica(pub))
    assert r.valido and r.ml_dsa_ok and r.ed25519_ok and r.documento_confere and r.chave_confiavel
    assert r.assinante["nome"] == "José Ação"
    assert "BEGIN" not in selo.read_text(encoding="utf-8")  # selo não carrega chave privada


def test_documento_alterado(cenario):
    _, doc, *_ = cenario
    doc.write_bytes(doc.read_bytes().replace(b"contrato", b"contratO", 1))
    r = core.verificar(doc)
    assert not r.valido and not r.documento_confere and r.ml_dsa_ok


def test_selo_adulterado_e_chave_trocada(cenario):
    tmp, doc, selo, _, _ = cenario
    d = json.loads(selo.read_text(encoding="utf-8"))
    d["motivo"] = "Outro motivo"
    selo.write_text(json.dumps(d), encoding="utf-8")
    r = core.verificar(doc)
    assert not r.valido and not r.ml_dsa_ok and not r.ed25519_ok
    outra = core.gerar_chave("Impostor")
    core.assinar(doc, outra)
    r = core.verificar(doc, confiar=core.ler_chave_publica(tmp / "jose.publica.json"))
    assert not r.valido and r.chave_confiavel is False and r.ml_dsa_ok


def test_senha(cenario):
    _, _, _, priv, _ = cenario
    with pytest.raises(core.SeloInvalido):
        core.ler_chave_privada(priv, "errada")
    with pytest.raises(core.SeloInvalido):
        core.ler_chave_privada(priv, None)


def test_cli(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PQSCAN_SENHA", "abc")
    (tmp_path / "a.txt").write_text("ata da reunião")
    assert runner.invoke(app, ["selo", "chave", "--nome", "Setor X", "--saida", "k"]).exit_code == 0
    assert runner.invoke(app, ["selo", "chave", "--nome", "Setor X", "--saida", "k"]).exit_code == 1  # não sobrescreve
    assert runner.invoke(app, ["selo", "assinar", "a.txt", "--chave", "k.privada.pem"]).exit_code == 0
    r = runner.invoke(app, ["selo", "verificar", "a.txt", "--confiar", "k.publica.json"])
    assert r.exit_code == 0 and "Selo válido" in r.output
    (tmp_path / "a.txt").write_text("ata da reunião alterada")
    assert runner.invoke(app, ["selo", "verificar", "a.txt"]).exit_code == 4
    assert runner.invoke(app, ["selo", "pagina", "v.html"]).exit_code == 0
    html = (tmp_path / "v.html").read_text(encoding="utf-8")
    assert "Verificador de selo" in html and "<script src" not in html


@pytest.mark.skipif(not shutil.which("node") or not (WEB / "node_modules").exists(),
                    reason="precisa de node e npm install em web/verificador")
def test_verificador_web_aceita_selo_do_python(cenario):
    tmp, doc, selo, _, pub = cenario
    cmd = ["node", str(WEB / "teste-node.mjs"), str(doc), str(selo), str(pub)]
    r = json.loads(subprocess.run(cmd, capture_output=True, text=True, check=True).stdout)
    assert r["valido"] and r["ml"] and r["ed"] and r["confiavel"]
    doc.write_bytes(b"outro")
    r = json.loads(subprocess.run(cmd, capture_output=True, text=True, check=True).stdout)
    assert not r["valido"] and not r["doc"]
