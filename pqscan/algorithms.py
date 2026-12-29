"""Catálogo de algoritmos: normaliza nomes e diz o risco base de cada um."""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class AlgoInfo:
    name: str  # nome canônico
    family: str  # RSA, ECC, DH, HASH-FRACO, ...
    quantum_vulnerable: bool = False
    classical_weak: bool = False
    risk: str = "BAIXO"  # risco base, sem considerar tamanho de chave
    nist_level: int | None = None  # nistQuantumSecurityLevel (CycloneDX)


_CATALOG: dict[str, AlgoInfo] = {}


def _add(*infos: AlgoInfo) -> None:
    for i in infos:
        _CATALOG[i.name] = i


_add(
    # assimétricos clássicos: vulneráveis ao algoritmo de Shor
    AlgoInfo("RSA", "RSA", quantum_vulnerable=True, risk="ALTO", nist_level=0),
    AlgoInfo("DSA", "DSA", quantum_vulnerable=True, risk="ALTO", nist_level=0),
    AlgoInfo("DH", "DH", quantum_vulnerable=True, risk="ALTO", nist_level=0),
    AlgoInfo("ECDH", "ECC", quantum_vulnerable=True, risk="ALTO", nist_level=0),
    AlgoInfo("ECDSA", "ECC", quantum_vulnerable=True, risk="ALTO", nist_level=0),
    AlgoInfo("EC", "ECC", quantum_vulnerable=True, risk="ALTO", nist_level=0),
    AlgoInfo("Ed25519", "ECC", quantum_vulnerable=True, risk="ALTO", nist_level=0),
    AlgoInfo("Ed448", "ECC", quantum_vulnerable=True, risk="ALTO", nist_level=0),
    AlgoInfo("X25519", "ECC", quantum_vulnerable=True, risk="ALTO", nist_level=0),
    AlgoInfo("X448", "ECC", quantum_vulnerable=True, risk="ALTO", nist_level=0),
    # quebrados hoje
    AlgoInfo("MD5", "HASH-FRACO", classical_weak=True, risk="CRITICO", nist_level=0),
    AlgoInfo("MD4", "HASH-FRACO", classical_weak=True, risk="CRITICO", nist_level=0),
    AlgoInfo("SHA-1", "HASH-FRACO", classical_weak=True, risk="ALTO", nist_level=0),
    AlgoInfo("DES", "CIFRA-FRACA", classical_weak=True, risk="CRITICO", nist_level=0),
    AlgoInfo("3DES", "CIFRA-FRACA", classical_weak=True, risk="CRITICO", nist_level=0),
    AlgoInfo("RC4", "CIFRA-FRACA", classical_weak=True, risk="CRITICO", nist_level=0),
    AlgoInfo("RC2", "CIFRA-FRACA", classical_weak=True, risk="CRITICO", nist_level=0),
    AlgoInfo("Blowfish", "CIFRA-FRACA", classical_weak=True, risk="ALTO", nist_level=0),
    AlgoInfo("AES-ECB", "AES", classical_weak=True, risk="ALTO"),
    AlgoInfo("SSL 3.0", "PROTOCOLO", classical_weak=True, risk="CRITICO"),
    AlgoInfo("SSL 2.0", "PROTOCOLO", classical_weak=True, risk="CRITICO"),
    AlgoInfo("SSH 1", "PROTOCOLO", classical_weak=True, risk="CRITICO"),
    AlgoInfo("TLS 1.0", "PROTOCOLO", classical_weak=True, risk="CRITICO"),
    AlgoInfo("TLS 1.1", "PROTOCOLO", classical_weak=True, risk="CRITICO"),
    # atenção
    AlgoInfo("TLS 1.2", "PROTOCOLO", risk="MEDIO"),
    AlgoInfo("AES-128", "AES", risk="MEDIO", nist_level=1),
    AlgoInfo("SHA-224", "SHA2", risk="MEDIO", nist_level=1),
    AlgoInfo("AES", "AES", risk="BAIXO"),  # tamanho desconhecido
    AlgoInfo("AES-192", "AES", risk="BAIXO", nist_level=3),
    AlgoInfo("SHA-256", "SHA2", risk="BAIXO", nist_level=2),
    AlgoInfo("TLS 1.3", "PROTOCOLO", risk="BAIXO"),
    AlgoInfo("HMAC-SHA1", "MAC", risk="BAIXO"),
    AlgoInfo("HMAC-SHA224", "MAC", risk="BAIXO"),
    AlgoInfo("HMAC", "MAC", risk="BAIXO"),  # hash escolhido em outro lugar do código
    AlgoInfo("PBKDF2", "KDF", risk="BAIXO"),  # a segurança depende do número de repetições
    # OK
    AlgoInfo("AES-256", "AES", risk="OK", nist_level=5),
    AlgoInfo("ChaCha20-Poly1305", "CHACHA", risk="OK", nist_level=5),
    AlgoInfo("SHA-384", "SHA2", risk="OK", nist_level=4),
    AlgoInfo("SHA-512", "SHA2", risk="OK", nist_level=5),
    AlgoInfo("SHA3", "SHA3", risk="OK", nist_level=4),
    AlgoInfo("BLAKE2", "BLAKE2", risk="OK"),
    AlgoInfo("HMAC-SHA256", "MAC", risk="OK"),
    AlgoInfo("HMAC-SHA384", "MAC", risk="OK"),
    AlgoInfo("HMAC-SHA512", "MAC", risk="OK"),
    AlgoInfo("ML-KEM", "PQC", risk="OK", nist_level=3),
    AlgoInfo("ML-KEM-512", "PQC", risk="OK", nist_level=1),
    AlgoInfo("ML-KEM-768", "PQC", risk="OK", nist_level=3),
    AlgoInfo("ML-KEM-1024", "PQC", risk="OK", nist_level=5),
    AlgoInfo("ML-DSA", "PQC", risk="OK", nist_level=3),
    AlgoInfo("ML-DSA-44", "PQC", risk="OK", nist_level=2),
    AlgoInfo("ML-DSA-65", "PQC", risk="OK", nist_level=3),
    AlgoInfo("ML-DSA-87", "PQC", risk="OK", nist_level=5),
    AlgoInfo("SLH-DSA", "PQC", risk="OK", nist_level=1),
    AlgoInfo("X25519MLKEM768", "PQC", risk="OK", nist_level=3),
    AlgoInfo("SecP256r1MLKEM768", "PQC", risk="OK", nist_level=3),
    AlgoInfo("SecP384r1MLKEM1024", "PQC", risk="OK", nist_level=5),
    AlgoInfo("sntrup761x25519", "PQC", risk="OK", nist_level=1),
    AlgoInfo("HMAC-MD5", "MAC", classical_weak=True, risk="MEDIO"),
)

UNKNOWN = AlgoInfo("DESCONHECIDO", "DESCONHECIDO", risk="BAIXO")

# (regex, nome canônico). Ordem importa: o primeiro que casar vence.
_ALIASES: list[tuple[str, str]] = [
    (r"^X25519[-_]?MLKEM[-_]?768$", "X25519MLKEM768"),
    (r"^MLKEM768X25519.*$", "X25519MLKEM768"),
    (r"^SNTRUP761X25519.*$", "sntrup761x25519"),
    (r"^HMAC[-_]?MD5.*$", "HMAC-MD5"),
    (r"^SECP256R1[-_]?MLKEM[-_]?768$", "SecP256r1MLKEM768"),
    (r"^SECP384R1[-_]?MLKEM[-_]?1024$", "SecP384r1MLKEM1024"),
    (r"^(ML[-_]?KEM|KYBER)[-_]?(512|768|1024)$", "ML-KEM-{2}"),
    (r"^(ML[-_]?KEM|KYBER|MLKEM)$", "ML-KEM"),
    (r"^ML[-_]?DSA[-_]?(44|65|87)$", "ML-DSA-{1}"),
    (r"^(ML[-_]?DSA|DILITHIUM\d?)$", "ML-DSA"),
    (r"^(SLH[-_]?DSA.*|SPHINCS.*)$", "SLH-DSA"),
    (r"^(RS|PS)(256|384|512)$", "RSA"),  # JWT
    (r"^ES(256|384|512)K?$", "ECDSA"),  # JWT
    (r"^EDDSA$", "Ed25519"),
    (r"^HS256$", "HMAC-SHA256"),
    (r"^HS384$", "HMAC-SHA384"),
    (r"^HS512$", "HMAC-SHA512"),
    (r"^HMAC[-_]?SHA[-_]?1$", "HMAC-SHA1"),
    (r"^HMAC[-_]?SHA[-_]?1(HEX)?$", "HMAC-SHA1"),
    (r"^HMAC(SHA[-_]?)?(256|384|512)((HEX)|(SIGNATURE))?$", "HMAC-SHA{2}"),
    (r"^HMAC[-_]SHA[-_](256|384|512)$", "HMAC-SHA{1}"),
    (r"^HMAC[-_]?SHA[-_]?224(HEX)?$", "HMAC-SHA224"),
    (r"^HMAC[-_]?SHA[-_]?384$", "HMAC-SHA384"),
    (r"^HMAC[-_]?SHA512_\d+$", "HMAC-SHA512"),
    (r"^HMAC[-_]?(SHA3|BLAKE2).*$", "HMAC"),
    (r"^PBKDF2.*$", "PBKDF2"),
    (r"^BLAKE2.*$", "BLAKE2"),
    (r"^SHA512_\d+$", "SHA-512"),
    (r"^HMAC[-_]?SHA[-_]?(2[-_])?256(-ETM@OPENSSH\.COM)?$", "HMAC-SHA256"),
    (r"^HMAC[-_]?SHA[-_]?(2[-_])?512(-ETM@OPENSSH\.COM)?$", "HMAC-SHA512"),
    (r"^HMAC[-_]?SHA[-_]?1(-ETM@OPENSSH\.COM|-96)?$", "HMAC-SHA1"),
    (r"^(SHA\d+WITH)?RSA(ENCRYPTION|[-_]?PSS|[-_]?OAEP)?$", "RSA"),
    (r"^SHA\d*WITHRSA.*$", "RSA"),
    (r"^SHA\d*WITHDSA$", "DSA"),
    (r"^SHA\d*WITHECDSA$", "ECDSA"),
    (r"^ECDSA([-_].*)?$", "ECDSA"),
    (r"^ECDHE?([-_].*)?$", "ECDH"),
    (r"^RSASSA.*$", "RSA"),
    (r"^TLS1([0-3])$", "TLS 1.{1}"),
    (r"^SSL30$", "SSL 3.0"),
    (r"^(EC|ECC|ELLIPTIC|ELLIPTICCURVE|SECP\d+[RK]1|PRIME256V1|P-?(256|384|521))$", "EC"),
    (r"^(ED25519|SSH-ED25519)$", "Ed25519"),
    (r"^ED448$", "Ed448"),
    (r"^ED(25519|448)(SIGNER|KEYPAIRGENERATOR)$", "Ed{1}"),  # BouncyCastle
    (r"^X25519$", "X25519"),
    (r"^X448$", "X448"),
    (r"^(DSA|SSH-DSS)$", "DSA"),
    (r"^(DH|DHE|DIFFIEHELLMAN|FFDHE\d+)$", "DH"),
    (r"^SSH-RSA$", "RSA"),
    (r"^MD5$", "MD5"),
    (r"^MD4$", "MD4"),
    (r"^SHA[-_]?1$|^SHA$", "SHA-1"),
    (r"^SHA[-_]?224$", "SHA-224"),
    (r"^SHA[-_]?(2[-_])?256$", "SHA-256"),
    (r"^SHA[-_]?(2[-_])?384$", "SHA-384"),
    (r"^SHA[-_]?(2[-_])?512(/256)?$", "SHA-512"),
    (r"^SHA[-_]?(224|256|384|512)(MANAGED|CRYPTOSERVICEPROVIDER|CNG|DIGEST)$", "SHA-{1}"),  # classes do .NET e BouncyCastle
    (r"^HMACSHA(256|384|512)ALGORITHM$", "HMAC-SHA{1}"),
    (r"^RIJNDAEL$", "AES"),
    (r"^AES(128|192|256)(CBCHMACSHA\d+|GCM|KW|KEYWRAP|ENCRYPTION)$", "AES-{1}"),  # Microsoft.IdentityModel
    (r"^SHA3.*$", "SHA3"),
    (r"^(3DES|TRIPLEDES|DESEDE|DES[-_]?EDE3?(-CBC)?|DES3|TDEA)$", "3DES"),
    (r"^DES([-_]?(CBC|ECB|CFB|OFB))?$", "DES"),
    (r"^(RC4|ARC4|ARCFOUR)$", "RC4"),
    (r"^(RC2|ARC2)$", "RC2"),
    (r"^(BLOWFISH|BF([-_]CBC)?)$", "Blowfish"),
    (r"^AES[-_/]?(128|192|256)?[-_/]ECB.*$", "AES-ECB"),
    (r"^AES[-_]?(128|192|256)([-_/].*)?$", "AES-{1}"),
    (r"^AES(/.*)?$", "AES"),
    (r"^CHACHA20.*$", "ChaCha20-Poly1305"),
    (r"^(SSLV?3|SSL[-_ ]?3(\.0)?)$", "SSL 3.0"),
    (r"^(SSLV?2|SSL[-_ ]?2(\.0)?)$", "SSL 2.0"),
    (r"^(TLSV?1(\.0)?|TLS[-_ ]?1(\.0|_0)?)$", "TLS 1.0"),
    (r"^(TLSV?1\.1|TLS[-_ ]?1[._]1)$", "TLS 1.1"),
    (r"^(TLSV?1\.2|TLS[-_ ]?1[._]2)$", "TLS 1.2"),
    (r"^(TLSV?1\.3|TLS[-_ ]?1[._]3)$", "TLS 1.3"),
]
_COMPILED = [(re.compile(rx, re.IGNORECASE), name) for rx, name in _ALIASES]


def normalize(name: str) -> str:
    """Converte um nome qualquer ('sha1', 'DESede', 'RS256') para o nome canônico."""
    raw = name.strip().strip("'\"").replace(" ", "").removeprefix("System.Security.Cryptography.")
    if raw in _CATALOG:
        return raw
    if "/" in raw:  # transformação Java: "AES/ECB/PKCS5Padding", "RSA/ECB/OAEP..."
        base, mode = raw.split("/")[0], raw.split("/")[1].upper()
        nbase = normalize(base)
        if nbase.startswith("AES") and mode == "ECB":
            return "AES-ECB"
        return nbase
    for rx, canon in _COMPILED:
        m = rx.match(raw)
        if m:
            return canon.format(*([m.group(0)] + list(m.groups())))
    return name.strip()


def info(name: str) -> AlgoInfo:
    return _CATALOG.get(normalize(name), UNKNOWN)


def is_known(name: str) -> bool:
    return normalize(name) in _CATALOG


_HASH_TOKEN = re.compile(r"(MD5|MD2|SHA-?1|SHA-?224|SHA-?256|SHA-?384|SHA-?512|SHA3-?\d+)", re.I)
_PK_TOKEN = re.compile(r"(RSA|ECDSA|DSA|ED25519)", re.I)


def split_combined(name: str) -> list[str]:
    """Separa nomes compostos de assinatura: 'SHA1withRSA', 'RSA-SHA256', 'ecdsa-with-SHA1'.

    Retorna [algoritmo de chave, hash] quando o nome tem os dois; senão [name].
    """
    raw = name.strip()
    if re.match(r"^(RS|ES|PS|HS)\d{3}$", raw, re.I) or raw.upper().startswith(("HMAC", "ECDSA-SHA2-")):
        return [raw]
    h = _HASH_TOKEN.search(raw)
    pk = _PK_TOKEN.search(raw)
    if h and pk:
        return [pk.group(1), h.group(1)]
    return [raw]
