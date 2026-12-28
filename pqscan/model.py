"""Modelo de dados comum a todos os scanners."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Literal

Source = Literal["code", "file", "config", "tls", "dependency"]
Primitive = Literal[
    "pke", "kem", "signature", "hash", "block-cipher", "stream-cipher", "ae",
    "mac", "kdf", "key-agree", "protocol", "other",
]
AssetType = Literal["algorithm", "certificate", "protocol", "related-crypto-material"]
Risk = Literal["CRITICO", "ALTO", "MEDIO", "BAIXO", "OK"]
Confidence = Literal["alta", "media", "baixa"]

SOURCES: tuple[str, ...] = ("code", "file", "config", "tls", "dependency")
RISKS: tuple[str, ...] = ("CRITICO", "ALTO", "MEDIO", "BAIXO", "OK")
CONFIDENCES: tuple[str, ...] = ("alta", "media", "baixa")


@dataclass
class Finding:
    source: Source
    location: str  # arquivo:linha ou host:porta
    algorithm: str
    primitive: Primitive
    key_size: int | None = None
    context: str = ""
    quantum_vulnerable: bool = False
    classical_weak: bool = False
    risk: Risk = "BAIXO"
    recommendation: str = ""
    confidence: Confidence = "media"
    asset_type: AssetType = "algorithm"
    priority: int = 0  # prioridade final (maior = mais urgente), calculada por risk.py
    asset: str = ""  # ativo do pqscan.yaml que casou com a localização
    extra: dict = field(default_factory=dict)  # metadados para CBOM/relatório (ex.: dados do certificado)
    id: str = field(default="")

    # Impressão calculada com a linha original, como até a 0.5.0. Fica só na memória (não é campo do
    # dataclass, então não vai para nenhum relatório) e serve para comparar com um achados.json antigo.
    impressao_antiga = ""

    def __post_init__(self) -> None:
        if self.source not in SOURCES:
            raise ValueError(f"source inválido: {self.source}")
        if self.risk not in RISKS:
            raise ValueError(f"risk inválido: {self.risk}")
        if self.confidence not in CONFIDENCES:
            raise ValueError(f"confidence inválida: {self.confidence}")
        if self.source != "dependency":
            from .algorithms import normalize

            self.algorithm = normalize(self.algorithm)
        if not self.id:
            self.id = self._stable_id()

    def _stable_id(self) -> str:
        raw = f"{self.source}|{self.location}|{self.algorithm}|{self.primitive}|{self.key_size}|{self.context}"
        return hashlib.sha256(raw.encode()).hexdigest()[:12]

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Asset:
    """Ativo descrito no pqscan.yaml (usado na priorização)."""
    match: str
    exposicao: Literal["internet", "interno"] = "interno"
    sensibilidade: str | None = None
    vida_util_anos: int = 0


@dataclass
class Host:
    host: str
    port: int = 443

    @classmethod
    def parse(cls, text: str) -> "Host":
        text = text.strip()
        if text.startswith("["):  # IPv6 [::1]:443
            addr, _, rest = text[1:].partition("]")
            port = int(rest.lstrip(":")) if rest.strip(":") else 443
            return cls._valido(addr, port, ipv6=True)
        if text.count(":") == 1:
            h, p = text.split(":")
            return cls._valido(h, int(p))
        return cls._valido(text, 443)

    @classmethod
    def _valido(cls, host: str, port: int, ipv6: bool = False) -> "Host":
        # o nome vai como argumento para o openssl: nada de espaço, opção (-x) ou caractere estranho
        padrao = r"[0-9A-Fa-f:.]+" if ipv6 else r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,252})"
        if not re.fullmatch(padrao, host) or not 0 < port < 65536:
            raise ValueError(f"Servidor inválido: {host}:{port}")
        return cls(host, port)

    def __str__(self) -> str:
        return f"{self.host}:{self.port}"
