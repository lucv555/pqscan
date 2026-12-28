"""Supressão de achados: arquivo .pqscanignore e comentário `pqscan:ignorar` na linha.

Formato do .pqscanignore (uma regra por linha, # para comentário):

    tests/**                  ignora arquivos que casam com o padrão (caminho relativo à raiz)
    id:3fa2b1c9d0e1           ignora um achado específico (id mostrado no CSV/relatório)
    regra:PY007               ignora todos os achados de uma regra
    alg:MD5@scripts/*         ignora um algoritmo em arquivos que casam com o padrão
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field, replace
from datetime import date
from pathlib import Path

from . import privacidade
from .model import Finding

ARQUIVO = ".pqscanignore"
MARCA_LINHA = re.compile(r"pqscan:\s*ignor(ar|e)", re.I)


@dataclass
class Regras:
    caminhos: list[str] = field(default_factory=list)
    ids: set[str] = field(default_factory=set)
    regras: set[str] = field(default_factory=set)
    algs: list[tuple[str, str]] = field(default_factory=list)

    def vazio(self) -> bool:
        return not (self.caminhos or self.ids or self.regras or self.algs)


def parse(text: str) -> Regras:
    r = Regras()
    for line in text.splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("id:"):
            r.ids.add(line[3:].strip())
        elif line.startswith("regra:"):
            r.regras.add(line[6:].strip())
        elif line.startswith("alg:"):
            alg, _, pat = line[4:].partition("@")
            r.algs.append((alg.strip().lower(), pat.strip() or "*"))
        else:
            r.caminhos.append(line.replace("\\", "/"))
    return r


def load(root: Path) -> Regras:
    return load_file(Path(root) / ARQUIVO)


def load_file(p: Path) -> Regras:
    """Arquivo ausente = nenhuma regra."""
    p = Path(p)
    return parse(p.read_text(encoding="utf-8")) if p.is_file() else Regras()


def _path_match(path: str, pattern: str) -> bool:
    pattern = pattern.rstrip("/")
    if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(path, pattern + "/*"):
        return True
    if pattern.endswith("/**"):
        return path.startswith(pattern[:-3] + "/")
    if "/" not in pattern:  # nome solto: casa em qualquer pasta
        return any(fnmatch.fnmatch(part, pattern) for part in path.split("/"))
    return path.startswith(pattern + "/")


def _relpath(f: Finding, base: str) -> str:
    loc = re.sub(r":\d+$", "", f.location)
    return loc[len(base) + 1:] if base and loc.startswith(base + "/") else loc


def _id_publicado(f: Finding) -> str:
    """Id que aparece no relatório, calculado do trecho limpo. O id da linha original vale para regras antigas."""
    return replace(f, context=privacidade.trecho(f), id="").id


def is_ignored(f: Finding, r: Regras, base: str, inline: bool = True) -> bool:
    if inline and "pqscan" in f.context and MARCA_LINHA.search(f.context):
        return True
    if r.vazio():
        return False
    if f.extra.get("regra") in r.regras:
        return True
    if r.ids and (f.id in r.ids or _id_publicado(f) in r.ids):
        return True
    path = _relpath(f, base)
    if any(_path_match(path, p) for p in r.caminhos):
        return True
    return any(f.algorithm.lower() == a and _path_match(path, p) for a, p in r.algs)


def apply(findings: list[Finding], r: Regras, base: str, inline: bool = True) -> tuple[list[Finding], int]:
    keep = [f for f in findings if not is_ignored(f, r, base, inline)]
    return keep, len(findings) - len(keep)


def add_id(root: Path, finding_id: str, motivo: str = "") -> Path:
    p = Path(root) / ARQUIVO
    linha = f"id:{finding_id}  # falso positivo ({date.today().isoformat()})" + (f": {motivo}" if motivo else "")
    texto = p.read_text(encoding="utf-8") if p.exists() else "# Achados suprimidos pelo pqscan (veja o README)\n"
    if not texto.endswith("\n"):
        texto += "\n"
    p.write_text(texto + linha + "\n", encoding="utf-8")
    return p
