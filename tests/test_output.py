import csv
import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

from pqscan import risk
from pqscan.config import Config
from pqscan.model import Asset
from pqscan.output import cbom, report
from pqscan.output import csv as csv_out
from pqscan.pipeline import ScanResult, scan_code_target

FIX = Path(__file__).parent / "fixtures"
SCHEMAS = Path(__file__).parent / "schemas"


@pytest.fixture(scope="module")
def resultado():
    cfg = Config(organizacao="Órgão Teste", ativos=[Asset("demo-repo/python", "internet", "saude", 20)])
    fs = risk.apply(scan_code_target(str(FIX / "demo-repo"))[0], cfg)
    return ScanResult(organizacao=cfg.organizacao, repos=["demo-repo"], findings=fs)


def _validator():
    reg = Registry()
    for nome in ("spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json"):
        reg = reg.with_resource(nome, Resource.from_contents(json.loads((SCHEMAS / nome).read_text(encoding="utf-8"))))
    schema = json.loads((SCHEMAS / "bom-1.6.schema.json").read_text(encoding="utf-8"))
    return Draft7Validator(schema, registry=reg)


def test_cbom_valida_no_schema(resultado, tmp_path):
    p = cbom.write(resultado.findings, tmp_path / "cbom.json", "Órgão Teste", "2026-12-16T00:00:00Z")
    doc = json.loads(p.read_text(encoding="utf-8"))
    erros = sorted(_validator().iter_errors(doc), key=lambda e: list(e.path))
    assert not erros, [f"{list(e.path)}: {e.message}" for e in erros[:5]]
    assert doc["specVersion"] == "1.6"
    tipos = {c["cryptoProperties"]["assetType"] for c in doc["components"] if c["type"] == "cryptographic-asset"}
    libs = [c for c in doc["components"] if c["type"] == "library"]
    assert any(c["name"] == "pycrypto" and c["purl"] == "pkg:pypi/pycrypto@2.6.1" for c in libs)
    assert {"algorithm", "certificate", "protocol", "related-crypto-material"} <= tipos
    rsa = [c for c in doc["components"] if c["name"] == "RSA-1024"][0]
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert all(c["evidence"]["occurrences"] for c in doc["components"])
    refs = [c["bom-ref"] for c in doc["components"]]
    assert len(refs) == len(set(refs))


def test_csv(resultado, tmp_path):
    p = csv_out.write(resultado.findings, tmp_path / "achados.csv")
    assert p.read_bytes().startswith(b"\xef\xbb\xbf")
    with open(p, encoding="utf-8-sig", newline="") as fh:
        linhas = list(csv.reader(fh, delimiter=";"))
    assert linhas[0][:3] == ["id", "risco", "prioridade"]
    assert len(linhas) == len(resultado.findings) + 1
    assert any(l[1] == "Crítico" for l in linhas[1:])


def test_relatorio(resultado, tmp_path):
    p = report.write(resultado, tmp_path / "relatorio.html")
    html = p.read_text(encoding="utf-8")
    for trecho in ("Resumo executivo", "As 10 prioridades", "Roteiro de migração", "Todos os achados",
                   "Metodologia e limitações", "Órgão Teste", "2035", "colhe agora, decifra depois"):
        assert trecho in html
    assert "http://" not in html.replace("http://www.w3.org", "")  # sem dependências externas
    assert "<script src" not in html and "<link" not in html
    top = report.top_prioridades(resultado.findings)
    assert len(top) == 10 and top[0].priority >= top[-1].priority
    assert top[0].asset == "demo-repo/python"  # o ativo sensível sobe para o topo


def test_nota(resultado):
    assert 0 <= resultado.nota <= 100


def test_purl_na_forma_canonica(resultado):
    purls = {f.extra["purl"] for f in resultado.findings if f.source == "dependency"}
    assert "pkg:npm/%40noble/post-quantum@0.2.1" in purls
    assert "pkg:golang/github.com/dgrijalva/jwt-go@v3.2.0%2Bincompatible" in purls
    assert "pkg:maven/org.bouncycastle/bcprov-jdk15on@1.70" in purls


def test_so_bibliotecas_para_ferramentas_sem_cbom(tmp_path):
    """O Dependency-Track 4.x recusa o arquivo inteiro se houver um componente cryptographic-asset."""
    from typer.testing import CliRunner

    from pqscan.cli import app

    alvo = tmp_path / "bibliotecas.cdx.json"
    r = CliRunner().invoke(app, ["code", str(FIX / "demo-repo"), "--motor", "regex", "--out", str(tmp_path / "s"),
                                 "--bibliotecas-cdx", str(alvo)])
    assert r.exit_code == 0, r.output
    doc = json.loads(alvo.read_text(encoding="utf-8"))
    assert not list(_validator().iter_errors(doc))
    completo = json.loads((tmp_path / "s" / "cbom.json").read_text(encoding="utf-8"))
    libs = {c["name"] for c in completo["components"] if c["type"] == "library"}
    assert {c["name"] for c in doc["components"]} == libs and len(libs) == 14
    assert {c["type"] for c in doc["components"]} == {"library"}


def test_tabelas_rolam_dentro_da_tela_pequena(resultado):
    from pqscan.output import executive

    for html in (report.render(resultado), executive.render(resultado)):
        assert "@media screen and (max-width: 700px)" in html
        assert html.count("<table") == html.count('<div class="rolagem" tabindex="0" role="region" aria-label="')
