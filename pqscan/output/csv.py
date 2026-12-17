"""Gera achados.csv (separador ';' e UTF-8 com BOM, para abrir direto no Excel em português)."""
from __future__ import annotations

import csv
from pathlib import Path

from ..labels import CONFIANCA, ORIGEM, PRIMITIVA, RISCO
from ..model import Finding

COLUNAS = ["id", "risco", "prioridade", "origem", "local", "algoritmo", "primitiva", "tamanho_chave",
           "vulneravel_quantico", "fraco_classico", "confianca", "ativo", "recomendacao", "contexto"]


def _seguro(v: str) -> str:
    """Evita injeção de fórmula no Excel/LibreOffice (célula começando com = + - @ tab ou CR)."""
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def rows(findings: list[Finding]) -> list[list[str]]:
    out = []
    for f in findings:
        out.append([
            f.id, RISCO[f.risk], str(f.priority), ORIGEM[f.source], f.location, f.algorithm,
            PRIMITIVA.get(f.primitive, f.primitive), str(f.key_size or ""),
            "sim" if f.quantum_vulnerable else "não", "sim" if f.classical_weak else "não",
            CONFIANCA[f.confidence], f.asset, f.recommendation, f.context,
        ])
    return [[_seguro(c) for c in linha] for linha in out]


def write(findings: list[Finding], path: str | Path) -> Path:
    path = Path(path)
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(COLUNAS)
        w.writerows(rows(findings))
    return path
