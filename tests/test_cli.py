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


def test_pasta_de_saida_impossivel_da_mensagem_util(tmp_path):
    ocupado = tmp_path / "ocupado"
    ocupado.write_text("sou um arquivo")
    r = runner.invoke(app, ["code", str(DEMO), "--motor", "regex", "--out", str(ocupado)])
    assert r.exit_code == 1 and "Não consegui gravar" in r.output and "--out" in r.output


def test_diagnostico_sem_dados_privados(monkeypatch):
    from pathlib import Path as P

    r = runner.invoke(app, ["diagnostico"])
    assert r.exit_code == 0, r.output
    for item in ("pqscan", "Python", "Sistema", "Semgrep", "OpenSSL", "git"):
        assert item in r.output
    assert str(P.home()) not in r.output and str(P.cwd()) not in r.output


def test_erro_inesperado_nao_mostra_variaveis():
    assert app.pretty_exceptions_show_locals is False


def test_alvo_que_nao_abriu_nao_passa_como_aprovado(tmp_path):
    """Um caminho errado na pipeline não pode virar 'nenhum achado, nota 100, código 0'."""
    r = runner.invoke(app, ["code", str(tmp_path / "caminho-errado"), "--out", str(tmp_path / "s")])
    assert r.exit_code == 1 and "incompleta" in r.output
    r = runner.invoke(app, ["code", str(DEMO / "go"), str(tmp_path / "caminho-errado"), "--motor", "regex",
                            "--out", str(tmp_path / "s")])
    assert r.exit_code == 0 and "Aviso" in r.output  # um alvo com erro não derruba os outros
    r = runner.invoke(app, ["code", str(DEMO / "certs"), str(tmp_path / "caminho-errado"), "--motor", "regex",
                            "--out", str(tmp_path / "s"), "--falhar-em", "CRITICO", "--comparar-com",
                            str(tmp_path / "s" / "achados.json")])
    assert r.exit_code != 0  # pediu para bloquear: análise pela metade não aprova
