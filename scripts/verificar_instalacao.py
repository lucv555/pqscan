"""Confere uma instalação do pqscan do começo ao fim, com dados inventados.

    python scripts/verificar_instalacao.py                    # usa o pqscan do PATH
    python scripts/verificar_instalacao.py /caminho/pqscan    # ou o executável indicado

Analisa o sistema de demonstração e um projeto com senhas fictícias, valida o CBOM contra o esquema oficial
CycloneDX 1.6 (se o pacote jsonschema estiver instalado) e confere que nenhuma senha saiu nos relatórios.
Sai com código 0 se tudo passou.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
SAIDAS = {"cbom.json", "relatorio.html", "executivo.html", "achados.csv", "achados.json"}
SENHA = "SENHA-FICTICIA-DE-TESTE"


def passo(nome: str, ok: bool, detalhe: str = "") -> None:
    print(f"{'ok   ' if ok else 'FALHA'} {nome}{': ' + detalhe if detalhe else ''}")
    if not ok:
        sys.exit(1)


def validar_esquema(doc: dict) -> list[str] | None:
    try:
        from jsonschema import Draft7Validator
        from referencing import Registry, Resource
    except ImportError:
        return None
    pasta = RAIZ / "tests" / "schemas"

    def ler(nome: str) -> dict:
        return json.loads((pasta / nome).read_text(encoding="utf-8"))

    reg: Registry = Registry()
    for nome in ("spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json"):
        reg = reg.with_resource(nome, Resource.from_contents(ler(nome)))
    return [e.message for e in Draft7Validator(ler("bom-1.6.schema.json"), registry=reg).iter_errors(doc)]


def main() -> None:
    exe = sys.argv[1] if len(sys.argv) > 1 else shutil.which("pqscan")
    passo("pqscan encontrado", bool(exe))

    def rodar(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([str(exe), *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)

    r = rodar("diagnostico")
    passo("diagnóstico", r.returncode == 0)
    print(r.stdout)
    with tempfile.TemporaryDirectory() as tmp:
        saida = Path(tmp) / "saida"
        r = rodar("code", str(RAIZ / "tests" / "fixtures" / "demo-repo"), "--out", str(saida))
        passo("análise da demonstração", r.returncode == 0, r.stderr[-500:])
        passo("cinco relatórios gerados", {p.name for p in saida.iterdir()} == SAIDAS)
        cbom = json.loads((saida / "cbom.json").read_text(encoding="utf-8"))
        passo("inventário com componentes", len(cbom["components"]) > 40, str(len(cbom["components"])))
        erros = validar_esquema(cbom)
        if erros is None:
            print("----- esquema CycloneDX 1.6: não conferido (instale jsonschema)")
        else:
            passo("esquema CycloneDX 1.6", not erros, "; ".join(erros[:3]))

        projeto = Path(tmp) / "projeto"
        projeto.mkdir()
        (projeto / "a.py").write_text(f'import hashlib\nh = hashlib.md5("{SENHA}".encode())\n', encoding="utf-8")
        (projeto / ".env").write_text(f"JWT_ALG=RS256 JWT_SECRET={SENHA}\n", encoding="utf-8")
        saida2 = Path(tmp) / "saida2"
        r = rodar("code", str(projeto), "--out", str(saida2), "--falhar-em", "CRITICO")
        passo("bloqueio com código 3 quando há achado crítico", r.returncode == 3, str(r.returncode))
        textos = [p.read_text(encoding="utf-8") for p in saida2.iterdir()] + [r.stdout, r.stderr]
        passo("nenhuma senha nos relatórios", not any(SENHA in t for t in textos))
    print("\nInstalação aprovada.")


if __name__ == "__main__":
    main()
