"""Motor Semgrep: analisa a estrutura do código (ignora comentários e textos entre aspas).

É opcional. Se o Semgrep não estiver instalado, o pqscan usa só as regras regex.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import subprocess
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

import yaml

# extensões que as regras Semgrep cobrem (as demais ficam só com regex)
EXTENSOES = {".py", ".java", ".kt", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".cs"}
MAX_CMD = 24000  # limite seguro de linha de comando no Windows (32 767)
MSG_RX = re.compile(r"alg=([^;]*)(?:;bits=(\S*))?")


@dataclass
class Match:
    rule_id: str
    path: Path
    line: int
    algorithm: str
    bits: int | None
    primitive: str
    text: str


@dataclass
class Resultado:
    matches: list[Match] = field(default_factory=list)
    analisados: set[Path] = field(default_factory=set)  # arquivos que o Semgrep conseguiu analisar
    regras: set[str] = field(default_factory=set)  # ids de regra que existem no Semgrep


def executavel() -> str | None:
    """semgrep no PATH ou na pasta do Python em uso (venv/pipx não ativados, comum no Windows)."""
    achado = shutil.which("semgrep")
    if achado:
        return achado
    base = Path(sys.executable).parent
    for pasta in (base, base / "Scripts", base / "bin"):
        achado = shutil.which("semgrep", path=str(pasta))
        if achado:
            return achado
    return None


def ambiente() -> dict[str, str]:
    """Variáveis que impedem o Semgrep de consultar a internet (versão nova e estatísticas de uso)."""
    return {**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"}


def disponivel() -> bool:
    return executavel() is not None


def rules_dir() -> Path:
    return Path(str(resources.files("pqscan") / "rules" / "semgrep"))


def rule_ids() -> set[str]:
    ids: set[str] = set()
    for p in rules_dir().glob("*.yaml"):
        for r in yaml.safe_load(p.read_text(encoding="utf-8")).get("rules", []):
            ids.add(r["id"])
    return ids


def _chunks(paths: list[Path]) -> list[list[Path]]:
    out: list[list[Path]] = []
    atual: list[Path] = []
    tam = 0
    for p in paths:
        n = len(str(p)) + 3
        if atual and tam + n > MAX_CMD:
            out.append(atual)
            atual, tam = [], 0
        atual.append(p)
        tam += n
    if atual:
        out.append(atual)
    return out


def _parse(data: dict) -> tuple[list[Match], set[Path], set[Path]]:
    matches = []
    for r in data.get("results", []):
        msg = r.get("extra", {}).get("message", "")
        m = MSG_RX.search(msg)
        if not m:
            continue
        meta = r.get("extra", {}).get("metadata", {}) or {}
        alg = m.group(1)
        alg = str((meta.get("map") or {}).get(alg, alg))
        bits_raw = m.group(2) or ""
        bits = int(bits_raw) if bits_raw.isdigit() else None
        matches.append(Match(
            rule_id=r["check_id"].split(".")[-1], path=Path(r["path"]).resolve(), line=r["start"]["line"],
            algorithm=alg, bits=bits, primitive=meta.get("primitive", "other"),
            text=(r.get("extra", {}).get("lines") or "").strip(),
        ))
    scanned = {Path(p).resolve() for p in data.get("paths", {}).get("scanned", [])}
    erro = {Path(e["path"]).resolve() for e in data.get("errors", []) if e.get("path")}
    return matches, scanned, erro


def run(files: list[Path], timeout: int = 600) -> Resultado:
    """Roda o Semgrep nos arquivos informados (passados um a um, para não depender de .semgrepignore)."""
    res = Resultado(regras=rule_ids())
    exe = executavel()
    alvos = [p.resolve() for p in files if p.suffix.lower() in EXTENSOES]
    if not exe or not alvos:
        return res
    env = ambiente()
    for chunk in _chunks(alvos):
        cmd = [exe, "scan", "--metrics=off", "--disable-version-check", "--quiet", "--json",
               "--timeout", "30", "--config", str(rules_dir()), *map(str, chunk)]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=timeout, env=env)
            data = json.loads(r.stdout or "{}")
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            continue  # o trecho fica só com regex
        matches, scanned, erro = _parse(data)
        res.matches += matches
        res.analisados |= scanned - erro
    return res
