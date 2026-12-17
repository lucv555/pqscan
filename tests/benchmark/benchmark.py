"""Benchmark do pqscan: mede acerto (recall) e precisão nos 100 casos de casos.yaml.

Uso: python tests/benchmark/benchmark.py [--motor auto|semgrep|regex]
"""
from __future__ import annotations

import argparse
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from pqscan.algorithms import normalize
from pqscan.scanners import code

AQUI = Path(__file__).parent
EXT = {"py": ".py", "java": ".java", "js": ".js", "ts": ".ts", "go": ".go", "cs": ".cs"}


def _embrulha(lang: str, codigo: str) -> str:
    """Coloca o trecho dentro de um arquivo válido da linguagem."""
    ind = lambda s, n: "\n".join(" " * n + l if l else l for l in s.splitlines())  # noqa: E731
    if lang == "java":
        return f"class Caso {{\n    void f() throws Exception {{\n{ind(codigo, 8)}\n    }}\n}}\n"
    if lang == "go":
        return f"package main\n\nfunc f() {{\n{ind(codigo, 4)}\n}}\n"
    if lang == "cs":
        return f"class Caso\n{{\n    void F()\n    {{\n{ind(codigo, 8)}\n    }}\n}}\n"
    return codigo + "\n"


@dataclass
class Resultado:
    motor: str
    vp: int = 0
    fp: int = 0
    fn: int = 0
    erros: list[str] = field(default_factory=list)

    @property
    def recall(self) -> float:
        return self.vp / max(1, self.vp + self.fn)

    @property
    def precisao(self) -> float:
        return self.vp / max(1, self.vp + self.fp)


def casos() -> list[dict]:
    return yaml.safe_load((AQUI / "casos.yaml").read_text(encoding="utf-8"))


def rodar(motor: str = "auto") -> Resultado:
    lista = casos()
    with tempfile.TemporaryDirectory() as tmp:
        raiz = Path(tmp) / "bench"
        raiz.mkdir()
        for c in lista:
            (raiz / f"caso_{c['id']:03d}{EXT[c['lang']]}").write_text(_embrulha(c["lang"], c["codigo"]), encoding="utf-8")
        efetivo = code.motor_efetivo(motor)
        achados = code.scan(raiz, motor=efetivo)
    por_caso: dict[int, Counter] = {}
    for f in achados:
        cid = int(f.location.split("caso_")[1][:3])
        por_caso.setdefault(cid, Counter())[normalize(f.algorithm)] += 1
    res = Resultado(efetivo)
    for c in lista:
        esperado = Counter(normalize(a) for a in c["esperado"])
        achado = Counter({k: 1 for k in por_caso.get(c["id"], Counter())})
        vp = sum((esperado & achado).values())
        res.vp += vp
        res.fn += sum(esperado.values()) - vp
        res.fp += sum(achado.values()) - vp
        if esperado != achado:
            res.erros.append(f"caso {c['id']} ({c['lang']}): esperado {sorted(esperado)}, achado {sorted(achado)}")
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--motor", default="auto", choices=["auto", "semgrep", "regex"])
    r = rodar(ap.parse_args().motor)
    print(f"Motor: {r.motor} | casos: {len(casos())} | acerto (recall): {r.recall:.1%} | precisão: {r.precisao:.1%}")
    print(f"Verdadeiros positivos: {r.vp} | falsos positivos: {r.fp} | não encontrados: {r.fn}")
    for e in r.erros:
        print("  -", e)
    return 0


if __name__ == "__main__":
    sys.exit(main())
