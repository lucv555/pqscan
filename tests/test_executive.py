from pathlib import Path

from pqscan import risk
from pqscan.config import Config
from pqscan.model import Asset
from pqscan.output import executive
from pqscan.pipeline import ScanResult, scan_code_target

FIX = Path(__file__).parent / "fixtures"


def _res():
    cfg = Config(organizacao="Órgão Teste", ativos=[Asset("demo-repo/python", "internet", "saude", 20)])
    fs = risk.apply(scan_code_target(str(FIX / "demo-repo"), motor="regex")[0], cfg)
    return ScanResult(organizacao=cfg.organizacao, repos=["demo-repo"], findings=fs)


def test_executivo(tmp_path):
    res = _res()
    html = executive.write(res, tmp_path / "executivo.html").read_text(encoding="utf-8")
    for trecho in ("Nota de prontidão", "Os 10 maiores riscos", "O que decidir agora", "2030", "2035", "Órgão Teste"):
        assert trecho in html
    assert "<script src" not in html and "<link" not in html
    riscos = executive.maiores_riscos(res.findings)
    assert len(riscos) == 10
    assert len({(r.sistema, r.problema) for r in riscos}) == 10  # agrupado, sem repetição
    assert all(r.risco in ("CRITICO", "ALTO", "MEDIO") for r in riscos)


def test_situacao():
    assert executive.situacao(10)[0] == "Crítica"
    assert executive.situacao(90)[0] == "Boa"
