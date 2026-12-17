"""Gera o CBOM no formato CycloneDX 1.6."""
from __future__ import annotations

import json
import re
import uuid
from pathlib import Path

from .. import __version__
from ..algorithms import info
from ..model import Finding
from ..risk import RISK_ORDER

PRIMITIVAS_CDX = {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf",
                  "key-agree", "kem", "ae", "combiner", "other", "unknown"}


def _occurrence(f: Finding) -> dict:
    m = re.match(r"^(.*):(\d+)$", f.location)
    if f.source != "tls" and m:
        occ = {"location": m.group(1), "line": int(m.group(2))}
    else:
        occ = {"location": f.location}
    if f.context:
        occ["additionalContext"] = f.context[:500]
    return occ


def _group_key(f: Finding) -> tuple:
    if f.source == "dependency":
        return ("dep", f.extra.get("purl"), f.location)
    if f.asset_type == "certificate":
        return ("cert", f.extra.get("fingerprint_sha256") or f.id)
    if f.asset_type == "related-crypto-material":
        return ("mat", f.extra.get("fingerprint") or f.id, f.location)
    return (f.asset_type, f.algorithm, f.primitive, f.key_size)


def _props(fs: list[Finding]) -> list[dict]:
    worst = max(fs, key=lambda x: (RISK_ORDER[x.risk], x.priority))
    props = [
        {"name": "pqscan:risco", "value": worst.risk},
        {"name": "pqscan:prioridade", "value": str(max(x.priority for x in fs))},
        {"name": "pqscan:vulneravel_quantico", "value": str(worst.quantum_vulnerable).lower()},
        {"name": "pqscan:fraco_classico", "value": str(worst.classical_weak).lower()},
        {"name": "pqscan:confianca", "value": worst.confidence},
        {"name": "pqscan:recomendacao", "value": worst.recommendation},
        {"name": "pqscan:origem", "value": ",".join(sorted({x.source for x in fs}))},
    ]
    if worst.extra.get("referencia"):
        props.append({"name": "pqscan:referencia", "value": worst.extra["referencia"]})
    return props


def _crypto_props(f: Finding) -> dict:
    i = info(f.algorithm)
    if f.asset_type == "certificate":
        e = f.extra
        return {"assetType": "certificate", "certificateProperties": {
            "subjectName": e.get("subject", ""), "issuerName": e.get("issuer", ""),
            "notValidBefore": e.get("not_before", ""), "notValidAfter": e.get("not_after", ""),
            "certificateFormat": "X.509"}}
    if f.asset_type == "related-crypto-material":
        p = {"type": f.extra.get("material", "key")}
        if f.key_size:
            p["size"] = f.key_size
        return {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": p}
    if f.asset_type == "protocol":
        tipo = "ssh" if f.algorithm.startswith("SSH") else "tls"
        ver = f.algorithm.split(" ", 1)[1] if " " in f.algorithm else f.algorithm
        p = {"type": tipo, "version": ver}
        if f.extra.get("cifra"):
            p["cipherSuites"] = [{"name": f.extra["cifra"]}]
        return {"assetType": "protocol", "protocolProperties": p}
    ap: dict = {"primitive": f.primitive if f.primitive in PRIMITIVAS_CDX else "other"}
    if f.key_size:
        ap["parameterSetIdentifier"] = str(f.key_size)
    if f.extra.get("curve"):
        ap["curve"] = f.extra["curve"]
    if f.algorithm == "AES-ECB":
        ap["mode"] = "ecb"
    level = 0 if (f.quantum_vulnerable or f.classical_weak) else i.nist_level
    if level is not None:
        ap["nistQuantumSecurityLevel"] = level
    return {"assetType": "algorithm", "algorithmProperties": ap}


def build(findings: list[Finding], organizacao: str = "Organização", timestamp: str | None = None) -> dict:
    groups: dict[tuple, list[Finding]] = {}
    for f in findings:
        groups.setdefault(_group_key(f), []).append(f)
    components = []
    for n, fs in enumerate(groups.values()):
        f = fs[0]
        if f.source == "dependency":
            lib = {"type": "library", "bom-ref": f"lib-{n}-{f.id}", "name": f.extra.get("pacote", f.algorithm),
                   "evidence": {"occurrences": [_occurrence(x) for x in fs]}, "properties": _props(fs)}
            if f.extra.get("versao"):
                lib["version"] = f.extra["versao"]
            if f.extra.get("purl"):
                lib["purl"] = f.extra["purl"]
            components.append(lib)
            continue
        name = f.algorithm
        if f.asset_type == "certificate":
            name = f.extra.get("subject") or f.algorithm
        elif f.asset_type == "related-crypto-material":
            name = f"{f.algorithm} {f.extra.get('material', 'chave')}".strip()
        if f.key_size and f.asset_type == "algorithm":
            name = f"{f.algorithm}-{f.key_size}"
        comp = {
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{n}-{f.id}",
            "name": name,
            "cryptoProperties": _crypto_props(f),
            "evidence": {"occurrences": [_occurrence(x) for x in fs]},
            "properties": _props(fs),
        }
        components.append(comp)
    meta: dict = {
        "tools": {"components": [{"type": "application", "name": "pqscan", "version": __version__}]},
        "component": {"type": "application", "name": organizacao, "bom-ref": "alvo"},
    }
    if timestamp:
        meta["timestamp"] = timestamp
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": meta,
        "components": components,
    }


def write(findings: list[Finding], path: str | Path, organizacao: str = "Organização",
          timestamp: str | None = None) -> Path:
    path = Path(path)
    path.write_text(json.dumps(build(findings, organizacao, timestamp), ensure_ascii=False, indent=2),
                    encoding="utf-8")
    return path
