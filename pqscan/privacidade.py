"""Limpa o que vai para os relatórios: senhas, dados pessoais e caminhos privados do código analisado.

O relatório precisa dizer onde está a criptografia (arquivo e linha) e qual é. Não precisa do resto da linha.
Por isso a regra é de permissão: um texto entre aspas só aparece se for feito de vocabulário de criptografia
("AES/CBC/PKCS5Padding", "RS256"). Qualquer outro vira ***.
"""
from __future__ import annotations

import re
import tempfile
from pathlib import Path

from .model import Finding

OCULTO = "***"

_PECAS = (
    "sunjce|sunec|aes|desede|tripledes|des|ede|tdea|rc|arc|arcfour|blowfish|bf|twofish|camellia|aria|seed|idea|cast|"
    "xchacha|chacha|poly|salsa|md|sha|keccak|shake|blake2[bs]|blake|ripemd|rmd|hmac|cmac|gmac|umac|mac|"
    "rsassa|rsaes|rsa|dsa|dss|ecdsa|ecdhe|ecdh|edh|dhe|dh|ecies|ecc|ec|eddsa|elgamal|ed|curve|secp|sect|prime|"
    "brainpool|nist|rs|ps|es|hs|krsa|mlkem|mldsa|ml|kem|slh|kyber|dilithium|sphincs|falcon|sntrup|ntru|"
    "cbc|gcm|ecb|ctr|cfb|ofb|ccm|xts|siv|pkcs|padding|nopadding|oaep|pss|mgf|with|and|none|"
    "tls|ssl|dtls|ssh|high|medium|low|null|anull|enull|exp|export|default|etm|openssh\\.com|libssh\\.org|"
    "encryption|pbkdf|scrypt|argon2id|argon2i|argon2d|argon|bcrypt|hkdf|kdf|diffie|hellman|group|exchange|"
    "ffdhe|modp|strength|seclevel|utf|[pxkrvt](?=-?\\d)|(?<!\\d)\\d{1,5}(?!\\d)"
)
VOCABULARIO = re.compile(rf"^(?=.*[a-z])(?:{_PECAS}|[\s/:_.,+!@=-])+$", re.I)
CHAVE_PUBLICA = re.compile(r"^[\w.-]*(?:alg|cipher|cifra|hash|digest|signature|curve|protocol|modulus|padding)[\w.-]*$", re.I)

_LINHA = re.compile(
    r"(?P<comentario>^.*?\*/|/\*.*?(?:\*/|$)|(?:^|\s+)(?:#|//).*$)"
    r"|(?P<aspas>[\"'`])(?P<miolo>(?:\\.|(?!(?P=aspas)).)*)(?P<fim>(?P=aspas)|$)", re.S)
_NUMEROS = re.compile(r"(?:\b(?:0x[0-9a-f]+|\d+)\s*,\s*){7,}(?:0x[0-9a-f]+|\d+)?|\b0x[0-9a-f]{8,}\b|\b\d{8,}\b", re.I)
_ATRIBUICAO = re.compile(
    r"([\w.-]{0,64}(?:senha|passw|pwd|secret|segredo|token|credenc|credential|api_?key)[\w.-]{0,64}\s{0,9}[=:]\s*)([^\s;,(){}\"'`]+)(?=[\s;,)}]|$)",
    re.I)

_URL = re.compile(r"(\b[\w+.-]{1,20}://)(?:[^\s/@\"']*@)?([^\s?#\"'<>]*)(?:[?#][^\s\"'<>]*)?")
_PASTA_USUARIO = re.compile(r"(?<![\w.])(?:[A-Za-z]:)?[\\/]+(?:Users|home)[\\/]+[^\\/\s\"';,]+")
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@(?!openssh\.com|libssh\.org|lysator\.liu\.se)(?:[\w-]{1,63}\.){1,8}[A-Za-z]{2,}\b")
_CPF = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")
_CN_PESSOA = re.compile(r"(CN=)(?:\\.|[^,+\\])*:\d{11}(?!\d)")  # ICP-Brasil, pessoa física: NOME:CPF


def texto(t: str) -> str:
    """Tira de um texto qualquer: usuário e senha de URL, pasta do usuário, e-mail e CPF."""
    t = _URL.sub(r"\1\2", t)
    t = _PASTA_USUARIO.sub("~", t)
    t = _CN_PESSOA.sub(rf"\1{OCULTO}:{OCULTO}", t)
    t = _CPF.sub(OCULTO, t)
    return _EMAIL.sub(OCULTO, t)


def _codigo(linha: str) -> str:
    def troca(m: re.Match) -> str:
        if m.group("comentario") is not None:
            return ""
        miolo, a, fim = m.group("miolo"), m.group("aspas"), m.group("fim")
        e_chave = bool(re.match(r"\s*:", linha[m.end():])) and CHAVE_PUBLICA.match(miolo)
        if not miolo or VOCABULARIO.match(miolo) or e_chave:
            return a + miolo + fim
        return a + OCULTO + fim

    limpo = _LINHA.sub(troca, linha)
    limpo = _ATRIBUICAO.sub(rf"\1{OCULTO}", limpo)
    return _NUMEROS.sub(OCULTO, limpo).strip()


def _config(f: Finding) -> str:
    chave = f.extra.get("chave")
    if chave:  # YAML, .env, JSON...: só a chave e o valor que casaram, não o resto da linha
        from .scanners.configs import CHAVE_GENERICA

        for m in CHAVE_GENERICA.finditer(f.context):
            if m.group(1) == chave:
                sep = "=" if "=" in m.group(0)[len(chave):] else ": "
                partes = re.split(r"([/:])", m.group(2))
                valor = "".join(p if not p or p in "/:" or VOCABULARIO.match(p) else OCULTO for p in partes)
                return f"{chave}{sep}{valor}"
        return f"{chave}: {f.algorithm}"
    linha = re.split(r"\s#", f.context, maxsplit=1)[0]
    diretiva, fim, _ = linha.partition(";")
    return (diretiva + fim).strip()


def trecho(f: Finding) -> str:
    """Trecho do achado pronto para o relatório."""
    if f.source == "code":
        return texto(_codigo(f.context))
    return texto(_config(f) if f.source == "config" else f.context)


def limpar(f: Finding) -> None:
    """Troca o trecho e os metadados do achado pela versão limpa (e o id, que é calculado do trecho)."""
    novo = trecho(f)
    if novo != f.context:
        f.context = novo
        f.id = f._stable_id()
    f.recommendation = texto(f.recommendation)
    f.extra = {k: texto(v) if isinstance(v, str) and k != "purl" else v for k, v in f.extra.items()}


def alvo(a: str) -> str:
    """Nome do repositório para mostrar: URL sem credencial, ou só o nome da pasta local."""
    if "://" in a or re.match(r"^[\w.-]+@[\w.-]+:", a):
        return _URL.sub(r"\1\2", a)
    return Path(a).resolve().name or a


def erro(a: str, exc: Exception) -> str:
    """Mensagem de erro de um alvo, sem caminho absoluto nem credencial."""
    msg = str(exc)
    if "://" not in a:
        for caminho in {str(Path(a).resolve()), a} - {".", ".."}:
            msg = msg.replace(caminho, alvo(a))
    msg = re.sub(re.escape(tempfile.gettempdir()) + r"[\\/]+pqscan-\w+[\\/]+", "", msg)
    return f"{alvo(a)}: {exc.__class__.__name__}: {texto(msg)}"
