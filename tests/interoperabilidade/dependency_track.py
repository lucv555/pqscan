"""Envia um cbom.json ao Dependency-Track, espera processar, exporta de volta e compara.

Só para um servidor de teste, recém-criado e descartável (veja o README desta pasta):
    python tests/interoperabilidade/dependency_track.py docs/exemplo/cbom.json http://localhost:18081
"""
from __future__ import annotations

import base64
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

SENHA = "somente-teste-" + uuid.uuid4().hex


def main(arquivo: str, base: str) -> int:
    if urllib.parse.urlparse(base).hostname not in ("localhost", "127.0.0.1"):
        print("Use só com um servidor de teste local.")
        return 2
    abrir = urllib.request.build_opener(urllib.request.ProxyHandler({})).open
    token = ""

    def pede(metodo: str, caminho: str, dados=None, formulario: bool = False) -> str:
        corpo = None if dados is None else (urllib.parse.urlencode(dados) if formulario else json.dumps(dados)).encode()
        tipo = "application/x-www-form-urlencoded" if formulario else "application/json"
        r = urllib.request.Request(base + caminho, corpo, {"Content-Type": tipo, "Accept": "*/*"}, method=metodo)
        if token:
            r.add_header("Authorization", f"Bearer {token}")
        with abrir(r, timeout=30) as resp:
            return resp.read().decode()

    versao = json.loads(pede("GET", "/api/version"))["version"]
    # o servidor novo nasce com admin/admin e exige a troca da senha no primeiro acesso
    pede("POST", "/api/v1/user/forceChangePassword",
         {"username": "admin", "password": "admin", "newPassword": SENHA, "confirmPassword": SENHA}, True)
    token = pede("POST", "/api/v1/user/login", {"username": "admin", "password": SENHA}, True)
    projeto = json.loads(pede("PUT", "/api/v1/project", {"name": "Empresa Exemplo", "version": "1"}))["uuid"]
    with open(arquivo, encoding="utf-8") as fh:
        enviado = json.load(fh)
    inicio = time.monotonic()
    recibo = json.loads(pede("PUT", "/api/v1/bom", {
        "project": projeto, "bom": base64.b64encode(json.dumps(enviado).encode()).decode()}))["token"]
    while json.loads(pede("GET", f"/api/v1/event/token/{recibo}"))["processing"]:
        if time.monotonic() - inicio > 60:
            print("O servidor não terminou de processar em 60 s.")
            return 1
        time.sleep(0.5)
    volta = json.loads(pede("GET", f"/api/v1/bom/cyclonedx/project/{projeto}?format=json&variant=inventory"))

    print(f"Dependency-Track {versao}; processado em {time.monotonic() - inicio:.1f} s")
    print(f"Componentes enviados: {len(enviado['components'])}; exportados: {len(volta.get('components', []))}; "
          f"CycloneDX {volta['specVersion']} na volta")
    for tipo in ("library", "cryptographic-asset"):
        ida = sorted(c["name"] for c in enviado["components"] if c["type"] == tipo)
        vol = sorted(c["name"] for c in volta.get("components", []) if c["type"] == tipo)
        print(f"  {tipo}: {len(ida)} enviados, {len(vol)} de volta, nomes iguais: {ida == vol}")
    for campo in ("purl", "version", "cryptoProperties", "properties", "evidence"):
        ida_n = sum(campo in c for c in enviado["components"])
        vol_n = sum(bool(c.get(campo)) for c in volta.get("components", []))
        print(f"  campo {campo}: {ida_n} enviados, {vol_n} de volta")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    try:
        sys.exit(main(sys.argv[1], sys.argv[2].rstrip("/")))
    except urllib.error.HTTPError as e:
        sys.exit(f"HTTP {e.code} em {e.url}: {e.read().decode()[:500]}")
