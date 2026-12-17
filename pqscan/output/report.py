"""Gera relatorio.html (português, offline, imprimível em PDF pelo navegador)."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from .. import __version__
from ..labels import CONFIANCA, ORIGEM, PQC, PRIMITIVA, RISCO
from ..model import Finding
from ..risk import RISK_ORDER

MESES = ["janeiro", "fevereiro", "março", "abril", "maio", "junho", "julho", "agosto", "setembro",
         "outubro", "novembro", "dezembro"]


def _data_pt(d: datetime) -> str:
    return f"{d.day} de {MESES[d.month - 1]} de {d.year}"


def top_prioridades(findings: list[Finding], n: int = 10) -> list[Finding]:
    vistos: set[tuple[str, str]] = set()
    out = []
    for f in sorted(findings, key=lambda x: (-x.priority, -RISK_ORDER[x.risk], x.location)):
        if f.risk == "OK":
            continue
        chave = (f.algorithm, f.location)
        if chave in vistos:
            continue
        vistos.add(chave)
        out.append(f)
        if len(out) == n:
            break
    return out


def fases(findings: list[Finding]) -> list[dict]:
    crit = [f for f in findings if f.risk == "CRITICO"]
    altos = [f for f in findings if f.risk == "ALTO"]
    alto_urg = [f for f in altos if f.priority > 3]  # subiu por exposição, sensibilidade ou Mosca
    if not alto_urg:  # sem ativos no pqscan.yaml não há como diferenciar: todos os altos vão para a fase 2
        alto_urg = altos
    resto = [f for f in findings if (f.risk == "ALTO" and f not in alto_urg) or f.risk == "MEDIO"]
    return [
        {"nome": "Fase 1 — 0 a 6 meses", "titulo": "Eliminar o que já está quebrado e preparar a base",
         "qtd": len(crit),
         "acoes": [
             f"Corrigir os {len(crit)} achados críticos (MD5, SHA-1, DES/3DES, RC4, RSA abaixo de 2048 bits, TLS 1.0/1.1).",
             "Ativar TLS 1.3 com o grupo híbrido X25519MLKEM768 nos sistemas expostos à internet.",
             "Nomear um responsável pela migração e incluir o pqscan na esteira de desenvolvimento para evitar novos usos.",
             "Exigir de fornecedores um plano pós-quântico nos contratos novos.",
         ]},
        {"nome": "Fase 2 — 6 a 18 meses", "titulo": "Proteger primeiro o que tem dado sensível ou de longa duração",
         "qtd": len(alto_urg),
         "acoes": [
             f"Migrar os {len(alto_urg)} achados de risco alto com prioridade elevada (dados sensíveis, expostos ou de longa duração).",
             "Trocas de chave: híbrido X25519MLKEM768, depois ML-KEM-768 (FIPS 203).",
             "Assinaturas novas: ML-DSA-65 (FIPS 204), em modo híbrido durante a transição; SLH-DSA (FIPS 205) para documentos de longa guarda.",
             "Testar compatibilidade de clientes, balanceadores e HSMs antes de cada mudança.",
         ]},
        {"nome": "Fase 3 — 18 a 36 meses", "titulo": "Concluir a migração antes do prazo de 2030",
         "qtd": len(resto),
         "acoes": [
             f"Tratar os {len(resto)} achados restantes de risco alto e médio.",
             "Atualizar a PKI interna para emitir certificados pós-quânticos ou híbridos.",
             "Padronizar AES-256-GCM e SHA-384 para dados de longa duração.",
             "Desligar RSA e ECC remanescentes e repetir o inventário para comprovar a conclusão.",
         ]},
    ]


def render(result, escopo: str | None = None) -> str:
    env = Environment(loader=PackageLoader("pqscan", "output/templates"),
                      autoescape=select_autoescape(["html", "j2"]))
    tpl = env.get_template("report.html.j2")
    findings = result.findings
    return tpl.render(
        r=result, versao=__version__, data=_data_pt(result.data),
        escopo=escopo, top=top_prioridades(findings), fases=fases(findings),
        findings=sorted(findings, key=lambda x: (-x.priority, -RISK_ORDER[x.risk], x.location)),
        RISCO=RISCO, ORIGEM=ORIGEM, PRIMITIVA=PRIMITIVA, CONFIANCA=CONFIANCA, PQC=PQC,
        qv=sum(1 for f in findings if f.quantum_vulnerable),
    )


def write(result, path: str | Path, escopo: str | None = None) -> Path:
    path = Path(path)
    path.write_text(render(result, escopo), encoding="utf-8")
    return path
