from typer.testing import CliRunner

from pqscan.cli import app
from pqscan.config import Config

runner = CliRunner()


def test_version():
    r = runner.invoke(app, ["--version"])
    assert r.exit_code == 0 and "pqscan" in r.output


def test_init_cria_e_le(tmp_path):
    alvo = tmp_path / "pqscan.yaml"
    r = runner.invoke(app, ["init", str(alvo)])
    assert r.exit_code == 0 and alvo.exists()
    cfg = Config.load(alvo)
    assert cfg.organizacao == "Órgão Exemplo"
    assert cfg.hosts[0].port == 443
    assert cfg.ativos[0].vida_util_anos == 20
    assert cfg.anos_ate_quantico == 10


def test_init_nao_sobrescreve(tmp_path):
    alvo = tmp_path / "pqscan.yaml"
    alvo.write_text("x: 1")
    r = runner.invoke(app, ["init", str(alvo)])
    assert r.exit_code == 1
    assert alvo.read_text() == "x: 1"


from pathlib import Path  # noqa: E402

DEMO = Path(__file__).parent / "fixtures" / "demo-repo"


def test_code_gera_arquivos(tmp_path):
    r = runner.invoke(app, ["code", str(DEMO), "--out", str(tmp_path)])
    assert r.exit_code == 0, r.output
    assert {p.name for p in tmp_path.iterdir()} == {"cbom.json", "relatorio.html", "executivo.html", "achados.csv", "achados.json"}
    assert "Nota de prontidão" in r.output


def test_tls_exige_autorizacao(tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("exemplo.invalid\n")
    r = runner.invoke(app, ["tls", str(hosts), "--out", str(tmp_path)])
    assert r.exit_code == 1 and "autorizado" in r.output


def test_all_com_config(tmp_path):
    cfg = tmp_path / "pqscan.yaml"
    cfg.write_text(f'organizacao: "Teste"\nrepos: ["{DEMO.as_posix()}"]\nativos:\n'
                   '  - {match: "demo-repo/java", exposicao: internet, sensibilidade: financeiro, vida_util_anos: 15}\n',
                   encoding="utf-8")
    r = runner.invoke(app, ["all", "--config", str(cfg), "--out", str(tmp_path / "s")])
    assert r.exit_code == 0, r.output
    assert (tmp_path / "s" / "relatorio.html").read_text(encoding="utf-8").count("Teste") >= 1
