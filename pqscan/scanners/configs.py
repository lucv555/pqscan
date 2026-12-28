"""Scanner de arquivos de configuração (nginx, apache, sshd, openssl, YAML/ENV)."""
from __future__ import annotations

import json
import re
from importlib import resources
from pathlib import Path

import yaml

from ..algorithms import is_known, normalize
from ..model import Finding
from ..suites import parse_cipher_suite, parse_ssh
from .common import read_text, rel, walk

CONFIG_EXT = {".conf", ".cnf", ".cfg", ".config"}
GENERIC_EXT = {".yaml", ".yml", ".env", ".properties", ".ini", ".toml", ".json"}
CONFIG_NAMES = {"sshd_config", "ssh_config", "httpd.conf", "nginx.conf", "openssl.cnf", "ssl.conf"}
COMENTARIO = re.compile(r"^\s*(#|;|//)")
PROTO_IGNORAR = {"all", "none", "default"}


def _load() -> tuple[list[dict], re.Pattern]:
    data = yaml.safe_load((resources.files("pqscan") / "rules" / "configs.yaml").read_text(encoding="utf-8"))
    dirs = [{**d, "rx": re.compile(d["pattern"])} for d in data["diretivas"]]
    return dirs, re.compile(data["chave_generica"])


DIRETIVAS, CHAVE_GENERICA = _load()


def is_candidate(path: Path) -> bool:
    n = path.name.lower()
    return (n in CONFIG_NAMES or path.suffix.lower() in CONFIG_EXT | GENERIC_EXT
            or n.startswith(".env") or "sites-available" in path.as_posix() or "sites-enabled" in path.as_posix())


def _split(value: str) -> list[str]:
    return [t for t in re.split(r"[\s:,]+", value.strip().strip(";").strip("'\"")) if t]


def _items(kind: str, value: str) -> list[tuple[str, str, int | None]]:
    """Converte o valor de uma diretiva em [(algoritmo, primitiva, tamanho)]."""
    out: list[tuple[str, str, int | None]] = []
    if kind == "protocols":
        for t in value.split():
            t = t.strip(";")
            if t.startswith("-") or t.lower() in PROTO_IGNORAR:
                continue
            t = t.lstrip("+")
            if is_known(t):
                out.append((normalize(t), "protocol", None))
    elif kind == "ciphers":
        for t in _split(value):
            for alg, prim in parse_cipher_suite(t):
                out.append((alg, prim, None))
    elif kind == "groups":
        for t in _split(value):
            n = {"prime256v1": "ECDH", "secp384r1": "ECDH", "secp521r1": "ECDH", "p-256": "ECDH",
                 "p-384": "ECDH", "x25519": "X25519", "x448": "X448"}.get(t.lower(), t)
            if is_known(n):
                out.append((normalize(n), "key-agree", None))
    elif kind.startswith("ssh_") and kind != "ssh_protocol":
        sub = {"ssh_kex": "kex", "ssh_hostkey": "hostkey", "ssh_ciphers": "cipher", "ssh_macs": "mac"}[kind]
        for t in _split(value.replace(":", ",")) if sub != "kex" else re.split(r"[\s,]+", value.strip()):
            out += parse_ssh(t, sub)
    elif kind == "ssh_protocol":
        if "1" in value.split(","):
            out.append(("SSH 1", "protocol", None))
    elif kind == "hostkey_path":
        for tag, alg in (("_rsa_", "RSA"), ("_dsa_", "DSA"), ("_ecdsa_", "ECDSA"), ("_ed25519_", "Ed25519")):
            if tag in Path(value).name + "_":
                out.append((alg, "signature", None))
    elif kind == "md":
        if is_known(value):
            out.append((normalize(value), "signature", None))
    elif kind == "bits":
        out.append(("RSA", "pke", int(value)))
    return out


def scan_text(text: str, location_base: str, generic: bool) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[int, str]] = set()
    for i, line in enumerate(text.splitlines()):
        if COMENTARIO.match(line):
            continue
        matched = False
        for d in DIRETIVAS:
            m = d["rx"].match(line)
            if not m:
                continue
            matched = True
            for alg, prim, size in _items(d["kind"], m.group(1)):
                key = (i, alg)
                if key in seen:
                    continue
                seen.add(key)
                out.append(Finding(
                    source="config", location=f"{location_base}:{i + 1}", algorithm=alg, primitive=prim,  # type: ignore[arg-type]
                    key_size=size, context=line.strip()[:200], confidence="alta",
                    asset_type="protocol" if prim == "protocol" else "algorithm",
                    extra={"regra": d["id"], "app": d["app"]},
                ))
        if generic and not matched:
            for m in CHAVE_GENERICA.finditer(line):
                for t in re.split(r"[,:/\s]+", m.group(2)):
                    if t and is_known(t) and normalize(t) not in ("AES",) and (i, normalize(t)) not in seen:
                        seen.add((i, normalize(t)))
                        out.append(Finding(
                            source="config", location=f"{location_base}:{i + 1}", algorithm=normalize(t),
                            primitive="other", context=line.strip()[:200], confidence="media",
                            extra={"regra": "CFGEN", "chave": m.group(1)},
                        ))
    return out


def _fix_primitive(f: Finding) -> Finding:
    """Ajusta a primitiva de achados genéricos pelo tipo do algoritmo."""
    if f.primitive != "other":
        return f
    from ..algorithms import info

    fam = info(f.algorithm).family
    f.primitive = {"HASH-FRACO": "hash", "SHA2": "hash", "SHA3": "hash", "CIFRA-FRACA": "block-cipher",
                   "AES": "block-cipher", "PROTOCOLO": "protocol", "MAC": "mac", "PQC": "kem",
                   "RSA": "pke", "ECC": "signature", "DSA": "signature", "DH": "key-agree"}.get(fam, "other")  # type: ignore[assignment]
    if f.primitive == "protocol":
        f.asset_type = "protocol"
    return f


def e_inventario(text: str) -> bool:
    """achados.json do pqscan ou CBOM/SBOM CycloneDX: descreve criptografia, não é configuração."""
    if '"pqscan"' not in text and '"CycloneDX"' not in text:
        return False
    try:
        d = json.loads(text)
    except ValueError:
        return False
    return isinstance(d, dict) and (d.get("ferramenta") == "pqscan" and "achados" in d
                                    or d.get("bomFormat") == "CycloneDX" and "specVersion" in d)


def scan(root: str | Path) -> list[Finding]:
    root = Path(root)
    out: list[Finding] = []
    for p in walk(root):
        if not is_candidate(p):
            continue
        text = read_text(p)
        if text is None or (p.suffix.lower() == ".json" and e_inventario(text)):
            continue
        generic = p.suffix.lower() in GENERIC_EXT or p.name.lower().startswith(".env")
        out += [_fix_primitive(f) for f in scan_text(text, rel(p, root), generic)]
    return out
