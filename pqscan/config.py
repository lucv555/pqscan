"""Leitura e criação do pqscan.yaml."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .model import Asset, Host

EXEMPLO_YAML = """\
# Configuração do pqscan
organizacao: "Órgão Exemplo"
repos:
  - "./sistema-a"
  # - "https://github.com/org/sistema-b.git"
hosts:
  # Só varra hosts próprios, públicos ou com autorização por escrito.
  - "portal.exemplo.gov.br:443"
ativos:
  - match: "sistema-a"        # trecho do caminho ou do host
    exposicao: internet       # internet | interno
    sensibilidade: saude      # pessoal | saude | financeiro | sigiloso
    vida_util_anos: 20        # por quantos anos o dado precisa ficar sigiloso
anos_ate_quantico: 10
anos_para_migrar: 5
"""


@dataclass
class Config:
    organizacao: str = "Organização"
    repos: list[str] = field(default_factory=list)
    hosts: list[Host] = field(default_factory=list)
    ativos: list[Asset] = field(default_factory=list)
    anos_ate_quantico: int = 10
    anos_para_migrar: int = 5

    @classmethod
    def from_dict(cls, data: dict | None) -> "Config":
        data = data or {}
        return cls(
            organizacao=str(data.get("organizacao", "Organização")),
            repos=[str(r) for r in data.get("repos") or []],
            hosts=[Host.parse(str(h)) for h in data.get("hosts") or []],
            ativos=[Asset(**a) for a in data.get("ativos") or []],
            anos_ate_quantico=int(data.get("anos_ate_quantico", 10)),
            anos_para_migrar=int(data.get("anos_para_migrar", 5)),
        )

    @classmethod
    def load(cls, path: str | Path) -> "Config":
        with open(path, encoding="utf-8") as fh:
            return cls.from_dict(yaml.safe_load(fh))


def write_example(path: str | Path, force: bool = False) -> Path:
    path = Path(path)
    if path.exists() and not force:
        raise FileExistsError(str(path))
    path.write_text(EXEMPLO_YAML, encoding="utf-8")
    return path
