"""Classificação de risco e priorização (desigualdade de Mosca)."""
from __future__ import annotations

from typing import Iterable

from .algorithms import info, normalize
from .config import Config
from .migration import recommend
from .model import Asset, Finding

RISK_ORDER = {"OK": 0, "BAIXO": 1, "MEDIO": 2, "ALTO": 3, "CRITICO": 4}
SENSIVEIS = {"pessoal", "saude", "saúde", "financeiro", "sigiloso"}
MIN_RSA = 2048


def base_risk(algorithm: str, primitive: str, key_size: int | None) -> tuple[str, bool, bool]:
    """Retorna (risco, vulnerável a quântico, fraco classicamente)."""
    name = normalize(algorithm)
    i = info(name)
    risk, qv, cw = i.risk, i.quantum_vulnerable, i.classical_weak
    if name in ("RSA", "DSA", "DH") and key_size and key_size < MIN_RSA:
        risk, cw = "CRITICO", True
    if name == "EC" and key_size and key_size < 224:
        risk, cw = "CRITICO", True
    if name == "SHA-1" and primitive == "signature":
        risk = "CRITICO"
    return risk, qv, cw


def classify(f: Finding, long_lived: bool = False) -> Finding:
    """Preenche risco, flags e recomendação de um achado."""
    if f.source == "dependency":  # risco e recomendação já vêm da base de bibliotecas (rules/deps.yaml)
        return f
    risk, qv, cw = base_risk(f.algorithm, f.primitive, f.key_size)
    f.algorithm = normalize(f.algorithm)
    f.risk, f.quantum_vulnerable, f.classical_weak = risk, qv, cw  # type: ignore[assignment]
    rec, ref = recommend(f.algorithm, f.primitive, long_lived=long_lived)
    if f.algorithm in ("RSA", "DSA", "DH", "EC") and cw:
        rec = (f"Urgente: chave de {f.key_size} bits já é considerada quebrável hoje. Trocar imediatamente "
               f"(no mínimo RSA 3072 ou ECDSA P-256) e planejar a migração pós-quântica: {rec[0].lower()}{rec[1:]}")
    if f.extra.get("nosec") and f.risk in ("CRITICO", "ALTO", "MEDIO") and not f.extra.get("uso_nao_cripto"):
        # nosec só tira do topo um hash revisado pelo time; chave fraca ou TLS antigo desce só um nível
        hash_fraco = f.algorithm in ("MD5", "SHA-1") and f.primitive == "hash"
        f.risk = "BAIXO" if hash_fraco else {"CRITICO": "ALTO", "ALTO": "MEDIO", "MEDIO": "BAIXO"}[f.risk]  # type: ignore[assignment]
        rec = ("Marcado como revisado no código (nosec). Confirme que não protege dados; se proteger, "
               "troque o algoritmo. " + rec)
    elif f.extra.get("uso_nao_cripto") and f.risk in ("CRITICO", "ALTO", "MEDIO"):
        f.risk = "BAIXO"
        rec = (f"Parece uso não criptográfico ({f.algorithm} como identificador, cache ou checksum), sem risco de "
               "segurança. Para deixar explícito: hashlib.md5(..., usedforsecurity=False) ou troque por SHA-256.")
    elif f.extra.get("codigo_teste") and f.risk in ("CRITICO", "ALTO", "MEDIO"):
        f.risk = {"CRITICO": "ALTO", "ALTO": "MEDIO", "MEDIO": "BAIXO"}[f.risk]  # type: ignore[assignment]
        rec = "Em código de teste/benchmark/exemplo (risco reduzido um nível). " + rec
    if f.extra.get("trust_store"):
        f.risk = "BAIXO"
        rec = ("Repositório de certificados raiz de terceiros (trust store). É atualizado pelo fornecedor; "
               "mantenha a biblioteca/sistema atualizados.")
    f.recommendation = rec
    f.extra.setdefault("referencia", ref)
    return f


def match_asset(location: str, assets: Iterable[Asset]) -> Asset | None:
    loc = location.lower().replace("\\", "/")
    for a in assets:
        if a.match and a.match.lower().replace("\\", "/") in loc:
            return a
    return None


def mosca(vida_util: int, anos_para_migrar: int, anos_ate_quantico: int) -> bool:
    """Desigualdade de Mosca: x + y > z => dado em risco ("colhe agora, decifra depois")."""
    return vida_util + anos_para_migrar > anos_ate_quantico


def prioritize(f: Finding, cfg: Config) -> Finding:
    asset = match_asset(f.location, cfg.ativos)
    long_lived = bool(asset and mosca(asset.vida_util_anos, cfg.anos_para_migrar, cfg.anos_ate_quantico))
    classify(f, long_lived=long_lived)
    score = RISK_ORDER[f.risk]
    motivos: list[str] = []
    if asset:
        f.asset = asset.match
        if f.risk != "OK":
            if asset.exposicao == "internet":
                score += 1
                motivos.append("exposto à internet")
            if asset.sensibilidade and asset.sensibilidade.lower() in SENSIVEIS:
                score += 1
                motivos.append(f"dado sensível ({asset.sensibilidade})")
            if f.quantum_vulnerable and long_lived:
                score += 1
                motivos.append("colhe agora, decifra depois (Mosca)")
    f.priority = score if f.risk != "OK" else 0
    f.extra["motivos_prioridade"] = motivos
    return f


def apply(findings: list[Finding], cfg: Config | None = None) -> list[Finding]:
    cfg = cfg or Config()
    for f in findings:
        prioritize(f, cfg)
    findings.sort(key=lambda x: (-x.priority, -RISK_ORDER[x.risk], x.location))
    return findings


def readiness_score(findings: list[Finding], n_ativos: int = 1) -> int:
    """Nota de prontidão 0–100: 100 − (crítico×10 + alto×4 + médio×1) / nº de ativos."""
    c = sum(1 for f in findings if f.risk == "CRITICO")
    a = sum(1 for f in findings if f.risk == "ALTO")
    m = sum(1 for f in findings if f.risk == "MEDIO")
    penalty = (c * 10 + a * 4 + m) / max(1, n_ativos)
    return max(0, round(100 - penalty))


def count_by_risk(findings: list[Finding]) -> dict[str, int]:
    out = {k: 0 for k in ("CRITICO", "ALTO", "MEDIO", "BAIXO", "OK")}
    for f in findings:
        out[f.risk] += 1
    return out
