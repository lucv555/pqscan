"""Núcleo do selo.

O selo é um arquivo JSON separado (documento.pdf.selo.json). O documento não é alterado, então
o selo vale para qualquer tipo de arquivo. A mensagem assinada é o JSON canônico do selo sem o
campo "assinaturas" (chaves ordenadas, sem espaços, ASCII com escapes \\uXXXX). Ambas as
assinaturas precisam conferir: ML-DSA-65 protege contra o computador quântico e Ed25519 cobre o
caso improvável de uma falha no algoritmo novo (abordagem híbrida recomendada por BSI e ANSSI).
"""
from __future__ import annotations

import base64
import os
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

FORMATO = "pqscan-selo/1"
FORMATO_CHAVE = "pqscan-chave-publica/1"
CONTEXTO = b"pqscan-selo-v1"
ALG = "ML-DSA-65+Ed25519"


class SeloInvalido(Exception):
    """Selo ou chave com formato inválido."""


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    try:
        return base64.b64decode(s, validate=True)
    except Exception as e:  # noqa: BLE001
        raise SeloInvalido(f"base64 inválido: {e}") from e


def canonico(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def impressao_digital(pk_mldsa: bytes, pk_ed: bytes) -> str:
    h = hashlib.sha256(pk_mldsa + pk_ed).hexdigest()[:32].upper()
    return " ".join(h[i:i + 4] for i in range(0, 32, 4))


def sha512_arquivo(path: Path) -> str:
    h = hashlib.sha512()
    with open(path, "rb") as f:
        for bloco in iter(lambda: f.read(1 << 20), b""):
            h.update(bloco)
    return h.hexdigest()


@dataclass
class ChavePrivada:
    nome: str
    mldsa: mldsa.MLDSA65PrivateKey
    ed: ed25519.Ed25519PrivateKey
    organizacao: str = ""

    @property
    def pk_mldsa(self) -> bytes:
        return self.mldsa.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)

    @property
    def pk_ed(self) -> bytes:
        return self.ed.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)

    def publica(self) -> dict:
        return {"formato": FORMATO_CHAVE, "nome": self.nome, "organizacao": self.organizacao, "algoritmo": ALG,
                "ml_dsa_65": _b64(self.pk_mldsa), "ed25519": _b64(self.pk_ed),
                "impressao_digital": impressao_digital(self.pk_mldsa, self.pk_ed)}


def _linha(t: str) -> str:
    return " ".join(str(t).split())[:200]


def gerar_chave(nome: str, organizacao: str = "") -> ChavePrivada:
    nome, organizacao = _linha(nome), _linha(organizacao)
    return ChavePrivada(nome, mldsa.MLDSA65PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate(), organizacao)


def salvar_chave(chave: ChavePrivada, prefixo: str | Path, senha: str | None) -> tuple[Path, Path]:
    prefixo = Path(prefixo)
    priv = prefixo.with_name(prefixo.name + ".privada.pem")
    pub = prefixo.with_name(prefixo.name + ".publica.json")
    for p in (priv, pub):
        if p.exists():
            raise FileExistsError(p)
    enc = ser.BestAvailableEncryption(senha.encode()) if senha else ser.NoEncryption()
    cab = f"# pqscan selo: chave privada de {chave.nome}. Não compartilhe este arquivo.\n"
    if chave.organizacao:
        cab += f"# organizacao: {chave.organizacao}\n"
    pem = b"".join(k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, enc) for k in (chave.mldsa, chave.ed))
    conteudo = f"# nome: {chave.nome}\n".encode() + cab.encode() + pem
    fd = os.open(priv, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(conteudo)
    pub.write_text(json.dumps(chave.publica(), ensure_ascii=False, indent=2), encoding="utf-8")
    return priv, pub


def ler_chave_privada(path: str | Path, senha: str | None) -> ChavePrivada:
    data = Path(path).read_bytes()
    meta = {}
    for linha in data.decode("utf-8", "replace").splitlines():
        if linha.startswith("# ") and ":" in linha:
            campo, v = linha[2:].split(":", 1)
            meta[campo.strip()] = v.strip()
    blocos = [b"-----BEGIN" + b for b in data.split(b"-----BEGIN")[1:]]
    pw = senha.encode() if senha else None
    ml = ed = None
    for b in blocos:
        try:
            k = ser.load_pem_private_key(b, pw)
        except TypeError as e:
            raise SeloInvalido("A chave é protegida por senha: informe a senha.") from e
        except ValueError as e:
            raise SeloInvalido("Senha incorreta ou chave corrompida.") from e
        if isinstance(k, mldsa.MLDSA65PrivateKey):
            ml = k
        elif isinstance(k, ed25519.Ed25519PrivateKey):
            ed = k
    if not (ml and ed):
        raise SeloInvalido("Arquivo de chave privada incompleto (precisa de ML-DSA-65 e Ed25519).")
    return ChavePrivada(meta.get("nome", "?"), ml, ed, meta.get("organizacao", ""))


def ler_chave_publica(path: str | Path) -> dict:
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if d.get("formato") != FORMATO_CHAVE:
        raise SeloInvalido("Arquivo não é uma chave pública do pqscan selo.")
    return d


def assinar(documento: str | Path, chave: ChavePrivada, motivo: str = "", agora: datetime | None = None,
            saida: str | Path | None = None) -> Path:
    documento = Path(documento)
    agora = (agora or datetime.now().astimezone()).replace(microsecond=0)
    corpo = {
        "formato": FORMATO,
        "documento": {"nome": documento.name, "tamanho": documento.stat().st_size, "sha512": sha512_arquivo(documento)},
        "assinante": {k: v for k, v in chave.publica().items() if k != "formato"},
        "assinado_em": agora.isoformat(),
        "motivo": motivo,
    }
    msg = canonico(corpo)
    selo = dict(corpo)
    selo["assinaturas"] = {"ml_dsa_65": _b64(chave.mldsa.sign(msg, CONTEXTO)), "ed25519": _b64(chave.ed.sign(msg))}
    saida = Path(saida) if saida else documento.with_name(documento.name + ".selo.json")
    saida.write_text(json.dumps(selo, ensure_ascii=False, indent=2), encoding="utf-8")
    return saida


@dataclass
class Resultado:
    valido: bool
    documento_confere: bool = False
    ml_dsa_ok: bool = False
    ed25519_ok: bool = False
    chave_confiavel: bool | None = None  # None: nenhuma chave de referência informada
    assinante: dict = field(default_factory=dict)
    assinado_em: str = ""
    motivo: str = ""
    problemas: list[str] = field(default_factory=list)


def verificar(documento: str | Path, selo_path: str | Path | None = None, confiar: dict | None = None) -> Resultado:
    documento = Path(documento)
    selo_path = Path(selo_path) if selo_path else documento.with_name(documento.name + ".selo.json")
    try:
        selo = json.loads(Path(selo_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SeloInvalido(f"Não consegui ler o selo {selo_path}: {e}") from e
    if selo.get("formato") != FORMATO:
        raise SeloInvalido("Arquivo não é um selo do pqscan (formato desconhecido).")
    r = Resultado(False, assinante=selo.get("assinante", {}), assinado_em=selo.get("assinado_em", ""),
                  motivo=selo.get("motivo", ""))
    sig = selo.get("assinaturas", {})
    corpo = {k: v for k, v in selo.items() if k != "assinaturas"}
    msg = canonico(corpo)
    pk_ml, pk_ed = _unb64(r.assinante.get("ml_dsa_65", "")), _unb64(r.assinante.get("ed25519", ""))
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(pk_ml).verify(_unb64(sig.get("ml_dsa_65", "")), msg, CONTEXTO)
        r.ml_dsa_ok = True
    except (InvalidSignature, ValueError):
        r.problemas.append("Assinatura ML-DSA-65 não confere.")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(pk_ed).verify(_unb64(sig.get("ed25519", "")), msg)
        r.ed25519_ok = True
    except (InvalidSignature, ValueError):
        r.problemas.append("Assinatura Ed25519 não confere.")
    if r.assinante.get("impressao_digital") != impressao_digital(pk_ml, pk_ed):
        r.problemas.append("Impressão digital do assinante não corresponde às chaves.")
    doc = corpo.get("documento", {})
    r.documento_confere = documento.stat().st_size == doc.get("tamanho") and sha512_arquivo(documento) == doc.get("sha512")
    if not r.documento_confere:
        r.problemas.append("O documento foi alterado depois de selado (ou não é o mesmo arquivo).")
    if confiar is not None:
        r.chave_confiavel = (confiar.get("ml_dsa_65") == r.assinante.get("ml_dsa_65")
                             and confiar.get("ed25519") == r.assinante.get("ed25519"))
        if not r.chave_confiavel:
            r.problemas.append("O selo não foi feito com a chave pública de referência informada.")
    r.valido = not r.problemas
    return r
