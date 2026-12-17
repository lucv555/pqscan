"""Decompõe nomes de suítes TLS e algoritmos SSH em algoritmos do catálogo."""
from __future__ import annotations

import re

# (algoritmo, primitiva)
Parts = list[tuple[str, str]]


def _cipher_part(tok: str) -> str | None:
    t = tok.upper()
    m = re.match(r"^AES[_-]?(128|256)", t)
    if m:
        return f"AES-{m.group(1)}"
    if t.startswith("AES"):
        return "AES"
    if t.startswith("CHACHA20"):
        return "ChaCha20-Poly1305"
    if t in ("DES-CBC3", "3DES", "DES_EDE3", "DES-EDE3", "EDE3"):
        return "3DES"
    if t.startswith("DES"):
        return "DES"
    if t.startswith("RC4"):
        return "RC4"
    if t.startswith("RC2"):
        return "RC2"
    return None


def parse_cipher_suite(name: str) -> Parts:
    """Aceita nomes OpenSSL (ECDHE-RSA-AES128-GCM-SHA256) e IANA (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)."""
    n = name.strip().upper()
    if not n or n.startswith(("!", "-", "+")) or "@" in n:
        return []
    out: Parts = []
    if n.startswith("TLS_") and "_WITH_" not in n:  # TLS 1.3: TLS_AES_256_GCM_SHA384
        body = n[4:]
        c = _cipher_part(body)
        if c:
            out.append((c, "ae"))
        return out
    if "_WITH_" in n:
        kx, _, rest = n.replace("TLS_", "", 1).replace("SSL_", "", 1).partition("_WITH_")
        tokens_kx = kx.split("_")
        cipher_tok = rest
        mac = rest.rsplit("_", 1)[-1]
    else:
        toks = n.split("-")
        # separa troca de chaves/autenticação do resto
        kx_toks = []
        i = 0
        while i < len(toks) and toks[i] in ("ECDHE", "EDH", "DHE", "ECDH", "DH", "RSA", "ECDSA", "DSS", "PSK", "ADH", "AECDH", "SRP", "KRB5", "EXP"):
            kx_toks.append(toks[i])
            i += 1
        tokens_kx = kx_toks
        cipher_tok = "-".join(toks[i:])
        mac = toks[-1] if len(toks) > i + 1 else ""
    if not cipher_tok:
        return []
    kx_set = set(tokens_kx)
    if kx_set & {"ECDHE", "ECDH", "AECDH"}:
        out.append(("ECDH", "key-agree"))
    elif kx_set & {"DHE", "EDH", "DH", "ADH"}:
        out.append(("DH", "key-agree"))
    elif "PSK" not in kx_set:
        out.append(("RSA", "pke"))  # troca de chaves RSA estática (sem PFS)
    if "ECDSA" in kx_set:
        out.append(("ECDSA", "signature"))
    elif "RSA" in kx_set and kx_set & {"ECDHE", "DHE", "EDH", "ECDH", "DH"}:
        out.append(("RSA", "signature"))
    elif "DSS" in kx_set:
        out.append(("DSA", "signature"))
    c = _cipher_part(cipher_tok.replace("_", "-").split("-GCM")[0].split("-CBC")[0] if not cipher_tok.startswith(("DES-CBC3", "DES_EDE3", "3DES")) else "3DES")
    if c:
        out.append((c, "block-cipher"))
    if mac == "MD5":
        out.append(("MD5", "mac"))
    elif mac == "SHA" and "GCM" not in cipher_tok:
        out.append(("HMAC-SHA1", "mac"))
    return out


SSH_KEX = {
    "diffie-hellman-group1-sha1": ("DH", 1024),
    "diffie-hellman-group14-sha1": ("DH", 2048),
    "diffie-hellman-group14-sha256": ("DH", 2048),
    "diffie-hellman-group16-sha512": ("DH", 4096),
    "diffie-hellman-group18-sha512": ("DH", 8192),
    "diffie-hellman-group-exchange-sha1": ("DH", None),
    "diffie-hellman-group-exchange-sha256": ("DH", None),
    "curve25519-sha256": ("X25519", 256),
    "curve25519-sha256@libssh.org": ("X25519", 256),
    "ecdh-sha2-nistp256": ("ECDH", 256),
    "ecdh-sha2-nistp384": ("ECDH", 384),
    "ecdh-sha2-nistp521": ("ECDH", 521),
    "sntrup761x25519-sha512@openssh.com": ("sntrup761x25519", None),
    "sntrup761x25519-sha512": ("sntrup761x25519", None),
    "mlkem768x25519-sha256": ("X25519MLKEM768", None),
}
SSH_HOSTKEY = {
    "ssh-rsa": [("RSA", "signature"), ("SHA-1", "signature")],
    "rsa-sha2-256": [("RSA", "signature")],
    "rsa-sha2-512": [("RSA", "signature")],
    "ssh-dss": [("DSA", "signature")],
    "ssh-ed25519": [("Ed25519", "signature")],
    "ssh-ed448": [("Ed448", "signature")],
}


def parse_ssh(token: str, kind: str) -> list[tuple[str, str, int | None]]:
    t = token.strip().lower()
    t_base = t.replace("-cert-v01@openssh.com", "")
    if not t or t.startswith(("-", "!")):
        return []
    t = t.lstrip("+^")
    if kind == "kex":
        if t in SSH_KEX:
            alg, size = SSH_KEX[t]
            return [(alg, "key-agree", size)]
        return []
    if kind == "hostkey":
        if t_base in SSH_HOSTKEY:
            return [(a, p, None) for a, p in SSH_HOSTKEY[t_base]]
        if t_base.startswith("ecdsa-sha2-nistp"):
            return [("ECDSA", "signature", int(t_base.rsplit("p", 1)[-1]))]
        if t_base.startswith("sk-"):
            return [("ECDSA" if "ecdsa" in t_base else "Ed25519", "signature", None)]
        return []
    if kind == "cipher":
        if t.startswith("aes128"):
            return [("AES-128", "block-cipher", None)]
        if t.startswith("aes192"):
            return [("AES-192", "block-cipher", None)]
        if t.startswith("aes256"):
            return [("AES-256", "block-cipher", None)]
        if t.startswith("chacha20"):
            return [("ChaCha20-Poly1305", "ae", None)]
        if t.startswith("3des"):
            return [("3DES", "block-cipher", None)]
        if t.startswith(("arcfour", "rc4")):
            return [("RC4", "block-cipher", None)]
        if t.startswith(("blowfish", "cast128")):
            return [("Blowfish", "block-cipher", None)]
        return []
    if kind == "mac":
        if "md5" in t:
            return [("HMAC-MD5", "mac", None)]
        if "sha1" in t:
            return [("HMAC-SHA1", "mac", None)]
        if "sha2-256" in t or "sha256" in t:
            return [("HMAC-SHA256", "mac", None)]
        if "sha2-512" in t or "sha512" in t:
            return [("HMAC-SHA512", "mac", None)]
        return []
    return []
