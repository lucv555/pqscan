"""Tabela algoritmo -> substituto recomendado (com referência)."""
from __future__ import annotations

from .algorithms import info, normalize

REF_FIPS203 = "https://csrc.nist.gov/pubs/fips/203/final"
REF_FIPS204 = "https://csrc.nist.gov/pubs/fips/204/final"
REF_FIPS205 = "https://csrc.nist.gov/pubs/fips/205/final"
REF_IR8547 = "https://csrc.nist.gov/pubs/ir/8547/ipd"
REF_SP800131 = "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"
REF_TLS_HYBRID = "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/"
REF_OWASP_SENHAS = "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"
REF_RFC8996 = "https://www.rfc-editor.org/rfc/rfc8996"


def recommend(algorithm: str, primitive: str, long_lived: bool = False) -> tuple[str, str]:
    """Retorna (recomendação em português, link de referência)."""
    name = normalize(algorithm)
    fam = info(name).family

    if fam == "PQC":
        return "Já é pós-quântico. Manter e acompanhar as versões das bibliotecas.", REF_IR8547
    if name in ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2"):
        return ("Migrar para TLS 1.3 e ativar o grupo híbrido X25519MLKEM768 "
                "(OpenSSL 3.5+, ou versões recentes de nginx/Java/Go)."), REF_RFC8996 if name != "TLS 1.2" else REF_TLS_HYBRID
    if name == "TLS 1.3":
        return "Ativar o grupo híbrido X25519MLKEM768 na troca de chaves.", REF_TLS_HYBRID
    if fam in ("RSA", "ECC", "DSA", "DH"):
        if primitive in ("signature",) or name in ("ECDSA", "DSA", "Ed25519", "Ed448"):
            if long_lived:
                return ("Assinatura de longa duração: migrar para SLH-DSA (FIPS 205). "
                        "Na transição, assinatura híbrida clássica + PQC."), REF_FIPS205
            return ("Migrar a assinatura para ML-DSA-65 (FIPS 204). "
                    "Na transição, usar híbrido ECDSA + ML-DSA."), REF_FIPS204
        if primitive in ("key-agree", "kem", "protocol") or name in ("ECDH", "DH", "X25519", "X448"):
            return ("Troca de chaves: usar o híbrido X25519MLKEM768 e depois ML-KEM-768 (FIPS 203)."), REF_FIPS203
        # pke ou genérico (geração de par de chaves): pode ser cifra ou assinatura
        return ("Substituir por algoritmo pós-quântico: ML-KEM-768 para troca de chaves/cifra "
                "(FIPS 203) ou ML-DSA-65 para assinatura (FIPS 204). Use híbrido na transição."), REF_IR8547
    if name in ("MD5", "MD4", "SHA-1"):
        return "Trocar por SHA-256 ou superior (SHA-384 para dados de longa duração).", REF_SP800131
    if name == "SHA-224":
        return "Trocar por SHA-384 ou SHA-512.", REF_SP800131
    if name == "SHA-256":
        msg = "Adequado hoje. Para dados de longa duração, preferir SHA-384." if long_lived else "Adequado. Nenhuma ação imediata."
        return msg, REF_SP800131
    if name in ("DES", "3DES", "RC4", "RC2", "Blowfish"):
        return "Trocar por AES-256-GCM.", REF_SP800131
    if name == "AES-ECB":
        return "Modo ECB vaza padrões dos dados. Trocar por AES-256-GCM.", REF_SP800131
    if name in ("AES-128", "AES"):
        return "Trocar por AES-256-GCM (resiste ao algoritmo de Grover).", REF_IR8547
    if name in ("AES-192",):
        return "Preferir AES-256-GCM.", REF_IR8547
    if name == "HMAC-SHA1":
        return "Ainda seguro como HMAC, mas trocar por HMAC-SHA256.", REF_SP800131
    if name == "HMAC":
        return "Conferir no código qual hash é usado. Preferir HMAC-SHA256.", REF_SP800131
    if name == "HMAC-MD5":
        return "Trocar por HMAC-SHA256.", REF_SP800131
    if name == "PBKDF2":
        return "Conferir o número de repetições. Para senhas com SHA-256, a OWASP indica 600 mil ou mais.", REF_OWASP_SENHAS
    if info(name).risk == "OK":
        return "Adequado. Nenhuma ação necessária.", REF_IR8547
    return "Revisar manualmente o uso deste algoritmo.", REF_IR8547
