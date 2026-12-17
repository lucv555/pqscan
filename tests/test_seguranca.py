"""Proteções contra repositórios maliciosos e contra quem tenta esconder achados."""
import os
from pathlib import Path

import pytest

from pqscan.model import Finding
from pqscan.output import csv as csv_out
from pqscan.output import markdown
from pqscan.pipeline import ScanResult, scan_code_target
from pqscan.scanners import code
from pqscan.scanners.common import walk
from pqscan.selo import core


@pytest.mark.skipif(os.name == "nt", reason="links simbólicos exigem privilégio no Windows")
def test_link_simbolico_para_fora_e_ignorado(tmp_path):
    fora = tmp_path / "segredo.pem"
    fora.write_text("-----BEGIN PRIVATE KEY-----\nxx\n-----END PRIVATE KEY-----\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "dentro.txt").write_text("ok")
    (repo / "id_rsa").symlink_to(fora)
    (repo / "atalho.txt").symlink_to(repo / "dentro.txt")
    nomes = {p.name for p in walk(repo)}
    assert nomes == {"dentro.txt", "atalho.txt"}


def test_csv_sem_injecao_de_formula():
    f = Finding(source="code", location="=HYPERLINK(\"http://x\")", algorithm="MD5", primitive="hash",
                context="@SUM(A1)")
    linha = csv_out.rows([f])[0]
    assert all(not c.startswith(("=", "@", "+", "-")) for c in linha)


def test_markdown_escapa_nome_de_arquivo():
    f = Finding(source="code", location="a`|@admin<img src=x>.py:1", algorithm="MD5", primitive="hash",
                risk="CRITICO", recommendation="Trocar | já")
    md = markdown.render(ScanResult(findings=[f], ignorados=2))
    linha = next(x for x in md.splitlines() if "MD5" in x)
    assert linha.count("|") == 5 and "<img" not in md and "@admin" not in md and "`a'" in linha
    assert "2 achado(s) suprimido(s)" in md


def test_ignore_arquivo_externo_desliga_regras_do_alvo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("import hashlib\nh = hashlib.md5(s)  # pqscan:ignorar\nk = hashlib.sha1(s)\n")
    (repo / ".pqscanignore").write_text("a.py\n")
    assert scan_code_target(str(repo), motor="regex")[0] == []
    fs, n = scan_code_target(str(repo), motor="regex", ignore_arquivo=tmp_path / "nao-existe")
    assert len(fs) == 2 and n == 0


def test_url_git_recusa_opcao_e_protocolo_estranho():
    for alvo in ("--upload-pack=touch x.git", "ext::sh -c x.git", "file:///etc.git"):
        with pytest.raises(ValueError):
            with code.Target(alvo):
                pass


def test_nome_da_chave_nao_injeta_linhas(tmp_path):
    k = core.gerar_chave("Fulano\n# organizacao: Banco Falso")
    priv, _ = core.salvar_chave(k, tmp_path / "k", None)
    assert core.ler_chave_privada(priv, None).organizacao == ""
    if os.name != "nt":
        assert (Path(priv).stat().st_mode & 0o777) == 0o600


def test_host_invalido():
    from pqscan.model import Host
    assert str(Host.parse("exemplo.com.br:8443")) == "exemplo.com.br:8443"
    assert Host.parse("[::1]:443").host == "::1"
    for ruim in ("-proxy evil:443", "a b", "x;rm", "h:0", "h:70000"):
        with pytest.raises(ValueError):
            Host.parse(ruim)
