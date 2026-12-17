"""Relatório executivo (executivo.html): uma visão de 2 páginas para a diretoria."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from .. import __version__
from ..algorithms import info
from ..labels import ORIGEM, RISCO
from ..model import Finding
from ..risk import RISK_ORDER
from .report import _data_pt

# cores de status (fixas): crítico, sério, atenção, bom; "baixo" fica neutro
COR_RISCO = {"CRITICO": "#dc3c3d", "ALTO": "#f18a59", "MEDIO": "#fbb315", "BAIXO": "#8a8a8a", "OK": "#0aac23"}
ICONE_RISCO = {"CRITICO": "▲", "ALTO": "●", "MEDIO": "◆", "BAIXO": "○", "OK": "✓"}
COR_SERIE = "#257de0"
ANO_OBSOLETO, ANO_PROIBIDO = 2030, 2035


def situacao(nota: int) -> tuple[str, str]:
    if nota < 40:
        return "Crítica", "CRITICO"
    if nota < 60:
        return "Preocupante", "ALTO"
    if nota < 80:
        return "Em andamento", "MEDIO"
    return "Boa", "OK"


def problema(f: Finding) -> str:
    """Descrição do problema em linguagem de negócio."""
    if f.source == "dependency":
        return f"Biblioteca {f.algorithm}: {f.context.split('.')[0].lower()}."
    fam = info(f.algorithm).family
    alg = f.algorithm
    if fam in ("RSA", "DSA", "DH", "ECC") and f.classical_weak:
        return f"Chave {alg} curta demais ({f.key_size} bits): já pode ser quebrada hoje."
    if fam in ("RSA", "DSA", "DH", "ECC"):
        uso = "assinatura digital" if f.primitive == "signature" else (
            "troca de chaves" if f.primitive in ("key-agree", "kem") else "criptografia de chave pública")
        return f"{alg} em {uso}: um computador quântico quebrará; dados copiados hoje poderão ser lidos no futuro."
    if fam == "HASH-FRACO":
        return f"{alg}: resumo criptográfico quebrado, permite falsificar dados e assinaturas."
    if fam == "CIFRA-FRACA":
        return f"{alg}: cifra antiga, dados protegidos por ela podem ser lidos por terceiros."
    if alg == "AES-ECB":
        return "Cifra AES em modo ECB: revela padrões dos dados protegidos."
    if fam == "PROTOCOLO" and f.classical_weak:
        return f"Conexões com {alg}: protocolo obsoleto, com ataques conhecidos."
    if alg == "TLS 1.2":
        return "Conexões em TLS 1.2: sem proteção pós-quântica possível."
    if alg == "AES-128":
        return "AES-128: margem de segurança menor contra computador quântico."
    return f"{alg}: revisar."


def sistema(f: Finding) -> str:
    if f.source == "tls":
        return f.location.rsplit(":", 1)[0] if f.location.count(":") == 1 else f.location
    return f.location.split("/", 1)[0]


def prazo(f: Finding) -> str:
    if f.risk == "CRITICO":
        return "0–6 meses"
    if f.risk == "ALTO" and f.priority > 3:
        return "6–18 meses"
    return "18–36 meses"


@dataclass
class Risco:
    sistema: str
    problema: str
    risco: str
    prioridade: int
    ocorrencias: int
    prazo: str
    acao: str


def maiores_riscos(findings: list[Finding], n: int = 10) -> list[Risco]:
    grupos: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        if f.risk in ("OK", "BAIXO"):
            continue
        grupos.setdefault((sistema(f), problema(f)), []).append(f)
    out = []
    for (sis, prob), fs in grupos.items():
        top = max(fs, key=lambda x: (x.priority, RISK_ORDER[x.risk]))
        frases = re.split(r"(?<=\.)\s", top.recommendation)
        acao = ("Trocar já (mínimo RSA 3072 ou ECDSA P-256) e planejar a migração pós-quântica."
                if frases[0].startswith("Urgente") else frases[0])
        out.append(Risco(sis, prob, top.risk, top.priority, len(fs), prazo(top), acao))
    out.sort(key=lambda r: (-r.prioridade, -RISK_ORDER[r.risco], -r.ocorrencias, r.sistema))
    return out[:n]


def _barras(contagem: dict[str, int]) -> list[dict]:
    maximo = max(1, *contagem.values())
    return [{"chave": k, "rotulo": RISCO[k], "valor": v, "pct": v / maximo, "cor": COR_RISCO[k],
             "icone": ICONE_RISCO[k], "texto": "#0b0b0b" if k == "MEDIO" else "#ffffff"}
            for k, v in contagem.items()]


def _por_origem(findings: list[Finding]) -> list[dict]:
    cont: dict[str, int] = {}
    for f in findings:
        if f.risk in ("CRITICO", "ALTO"):
            cont[f.source] = cont.get(f.source, 0) + 1
    maximo = max([1, *cont.values()])
    return [{"rotulo": ORIGEM[k], "valor": v, "pct": v / maximo}
            for k, v in sorted(cont.items(), key=lambda kv: -kv[1])]


def render(result) -> str:
    env = Environment(loader=PackageLoader("pqscan", "output/templates"), autoescape=select_autoescape(["html", "j2"]))
    hoje = result.data if isinstance(result.data, datetime) else datetime.now(timezone.utc)
    nota = result.nota
    sit, sit_risco = situacao(nota)
    fs = result.findings
    return env.get_template("executivo.html.j2").render(
        r=result, data=_data_pt(hoje), versao=__version__, nota=nota, situacao=sit,
        situacao_cor=COR_RISCO[sit_risco], situacao_icone=ICONE_RISCO[sit_risco],
        barras=_barras(result.contagem), origens=_por_origem(fs), riscos=maiores_riscos(fs),
        cor_serie=COR_SERIE, COR_RISCO=COR_RISCO, ICONE_RISCO=ICONE_RISCO, RISCO=RISCO,
        acao=sum(1 for f in fs if f.risk in ("CRITICO", "ALTO", "MEDIO")),
        criticos=result.contagem["CRITICO"], qv=sum(1 for f in fs if f.quantum_vulnerable),
        sistemas=result.n_ativos, ano=hoje.year,
        anos_obsoleto=ANO_OBSOLETO - hoje.year, anos_proibido=ANO_PROIBIDO - hoje.year,
        ANO_OBSOLETO=ANO_OBSOLETO, ANO_PROIBIDO=ANO_PROIBIDO,
    )


def write(result, path: str | Path) -> Path:
    path = Path(path)
    path.write_text(render(result), encoding="utf-8")
    return path
