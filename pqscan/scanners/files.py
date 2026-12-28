"""Scanner de certificados e chaves no disco.

Nunca registra o conteúdo de chaves privadas: só tipo, tamanho e impressão digital.
"""
from __future__ import annotations

import hashlib
import re
import warnings
from datetime import timezone
from importlib import import_module
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.serialization import pkcs12

from ..model import Finding, Source
from .common import rel, walk



def _antigo(modulo: str, *classes: str) -> Any:
    """Classes de algoritmos que a biblioteca cryptography avisou que vai remover (DSA e DH).

    Sem elas o pqscan continua funcionando: essas chaves passam a aparecer como não lidas.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            m = import_module(f"cryptography.hazmat.primitives.asymmetric.{modulo}")
            return tuple(getattr(m, c) for c in classes)
        except (ImportError, AttributeError):
            return ()


DSA = _antigo("dsa", "DSAPublicKey", "DSAPrivateKey")
DH = _antigo("dh", "DHPublicKey", "DHPrivateKey")
EXTENSOES = {".pem", ".crt", ".cer", ".der", ".key", ".p12", ".pfx", ".jks", ".pub", ".p7b", ".csr"}
NOMES = re.compile(r"^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$")
PEM_BLOCO = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----.+?-----END \1-----", re.S)


def is_candidate(path: Path) -> bool:
    return path.suffix.lower() in EXTENSOES or bool(NOMES.match(path.name))


def key_info(key) -> tuple[str, int | None, str]:
    """(algoritmo, tamanho, detalhe) de uma chave pública ou privada."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return "RSA", key.key_size, ""
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return "ECDSA", key.curve.key_size, key.curve.name
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return "Ed25519", 256, ""
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return "Ed448", 456, ""
    if isinstance(key, (x25519.X25519PublicKey, x25519.X25519PrivateKey)):
        return "X25519", 256, ""
    if isinstance(key, (x448.X448PublicKey, x448.X448PrivateKey)):
        return "X448", 448, ""
    if isinstance(key, DSA):
        return "DSA", key.key_size, ""
    if isinstance(key, DH):
        return "DH", key.key_size, ""
    # chaves pós-quânticas (cryptography >= 48): MLDSA65PublicKey, MLKEM768PrivateKey...
    m = re.match(r"^(MLDSA|MLKEM)(\d+)", type(key).__name__)
    if m:
        return f"{m.group(1)[:2]}-{m.group(1)[2:]}-{m.group(2)}", None, ""
    return type(key).__name__, None, ""


def _fingerprint_pub(pub) -> str:
    try:
        der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    except Exception:  # noqa: BLE001
        return ""
    return "SHA256:" + hashlib.sha256(der).hexdigest()[:32]


def _hash_name(cert: x509.Certificate) -> str | None:
    try:
        h = cert.signature_hash_algorithm
    except Exception:  # noqa: BLE001 - algoritmo desconhecido pela biblioteca
        return None
    return h.name if h else None


def cert_findings(cert: x509.Certificate, location: str, source: Source = "file") -> list[Finding]:
    """Achados de um certificado: chave pública + hash da assinatura."""
    pub = cert.public_key()
    alg, size, curve = key_info(pub)
    nb = cert.not_valid_before_utc.astimezone(timezone.utc)
    na = cert.not_valid_after_utc.astimezone(timezone.utc)
    subject = cert.subject.rfc4514_string()
    meta = {
        "subject": subject,
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": nb.isoformat(),
        "not_after": na.isoformat(),
        "serial": format(cert.serial_number, "x"),
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "curve": curve,
        "self_signed": cert.subject == cert.issuer,
        "signature_algorithm": cert.signature_algorithm_oid._name,
    }
    sig_alg = "Ed25519" if alg == "Ed25519" else ("Ed448" if alg == "Ed448" else alg)
    out = [Finding(
        source=source, location=location, algorithm=sig_alg, primitive="signature", key_size=size,
        context=f"Certificado {subject} (válido até {na.date().isoformat()})",
        confidence="alta", asset_type="certificate", extra=meta,
    )]
    h = _hash_name(cert)
    if h:
        out.append(Finding(
            source=source, location=location, algorithm=h, primitive="signature",
            context=f"Hash da assinatura do certificado {subject}",
            confidence="alta", asset_type="algorithm", extra={"subject": subject},
        ))
    return out


def key_finding(key, location: str, private: bool, extra_ctx: str = "") -> Finding:
    alg, size, curve = key_info(key)
    pub = key.public_key() if private and hasattr(key, "public_key") else key
    tipo = "Chave privada" if private else "Chave pública"
    ctx = f"{tipo} {alg}{' ' + curve if curve else ''}{' ' + str(size) + ' bits' if size else ''}{extra_ctx}"
    return Finding(
        source="file", location=location, algorithm=alg,
        primitive="key-agree" if alg in ("X25519", "X448", "DH") else "kem" if alg.startswith("ML-KEM") else "pke" if alg == "RSA" else "signature",
        key_size=size, context=ctx, confidence="alta", asset_type="related-crypto-material",
        extra={"material": "private-key" if private else "public-key",
               "fingerprint": _fingerprint_pub(pub), "curve": curve},
    )


def _unknown(location: str, ctx: str) -> Finding:
    return Finding(source="file", location=location, algorithm="DESCONHECIDO", primitive="other",
                   context=ctx, confidence="baixa", asset_type="related-crypto-material")


TRUST_STORE_MIN = 10


def _scan_pem(data: bytes, location: str) -> list[Finding]:
    out: list[Finding] = []
    labels = [m.group(1) for m in PEM_BLOCO.finditer(data)]
    n_certs = sum(lb in (b"CERTIFICATE", b"TRUSTED CERTIFICATE") for lb in labels)
    if n_certs >= TRUST_STORE_MIN and n_certs == len(labels):
        return [Finding(source="file", location=location, algorithm="RSA", primitive="signature",
                        context=f"Repositório de certificados raiz (trust store) com {n_certs} certificados de terceiros",
                        confidence="alta", asset_type="certificate", extra={"trust_store": True, "certificados": n_certs})]
    k: Any
    for m in PEM_BLOCO.finditer(data):
        label = m.group(1).decode()
        block = m.group(0)
        try:
            if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                out += cert_findings(x509.load_pem_x509_certificate(block), location)
            elif label == "ENCRYPTED PRIVATE KEY" or b"Proc-Type: 4,ENCRYPTED" in block:
                tipo = label.replace(" PRIVATE KEY", "").replace("ENCRYPTED", "").strip() or "?"
                alg = {"RSA": "RSA", "EC": "ECDSA", "DSA": "DSA"}.get(tipo, "DESCONHECIDO")
                f = _unknown(location, "Chave privada protegida por senha (algoritmo/tamanho não lidos)")
                if alg != "DESCONHECIDO":
                    f = Finding(source="file", location=location, algorithm=alg, primitive="pke",
                                context=f"Chave privada {alg} protegida por senha (tamanho não lido)",
                                confidence="media", asset_type="related-crypto-material",
                                extra={"material": "private-key"})
                out.append(f)
            elif label == "OPENSSH PRIVATE KEY":
                try:
                    k = serialization.load_ssh_private_key(block, password=None)
                    out.append(key_finding(k, location, private=True, extra_ctx=" (OpenSSH)"))
                except (ValueError, TypeError):
                    out.append(_unknown(location, "Chave privada OpenSSH protegida por senha"))
            elif label.endswith("PRIVATE KEY"):
                k = serialization.load_pem_private_key(block, password=None)
                out.append(key_finding(k, location, private=True))
            elif label.endswith("PUBLIC KEY"):
                k = serialization.load_pem_public_key(block)
                out.append(key_finding(k, location, private=False))
            elif label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
                csr = x509.load_pem_x509_csr(block)
                f = key_finding(csr.public_key(), location, private=False, extra_ctx=" (pedido de certificado)")
                out.append(f)
        except (ValueError, TypeError) as exc:
            out.append(_unknown(location, f"Bloco PEM '{label}' não pôde ser lido: {exc.__class__.__name__}"))
    return out


def _scan_der(data: bytes, location: str) -> list[Finding]:
    try:
        return cert_findings(x509.load_der_x509_certificate(data), location)
    except ValueError:
        pass
    try:
        return [key_finding(serialization.load_der_private_key(data, password=None), location, True)]
    except (ValueError, TypeError):
        pass
    try:
        return [key_finding(serialization.load_der_public_key(data), location, False)]
    except (ValueError, TypeError):
        return []


def _scan_p12(data: bytes, location: str) -> list[Finding]:
    try:
        key, cert, extras = pkcs12.load_key_and_certificates(data, password=None)
    except (ValueError, TypeError):
        try:
            key, cert, extras = pkcs12.load_key_and_certificates(data, password=b"")
        except (ValueError, TypeError):
            return [_unknown(location, "Arquivo PKCS#12 protegido por senha (conteúdo não lido)")]
    out: list[Finding] = []
    if key is not None:
        out.append(key_finding(key, location, private=True, extra_ctx=" (PKCS#12)"))
    for c in [cert, *(extras or [])]:
        if c is not None:
            out += cert_findings(c, location)
    return out


def _scan_ssh_pub(text: str, location: str) -> list[Finding]:
    out: list[Finding] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            k = serialization.load_ssh_public_key(line.encode())
        except (ValueError, TypeError, Exception):  # noqa: BLE001
            continue
        out.append(key_finding(k, location, private=False, extra_ctx=" (SSH)"))
    return out


def scan_file(path: Path, location: str) -> list[Finding]:
    with warnings.catch_warnings():  # ler uma chave DSA ou DH antiga não é problema do pqscan: é o achado
        warnings.simplefilter("ignore")
        return _scan_file(path, location)


def _scan_file(path: Path, location: str) -> list[Finding]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    suffix = path.suffix.lower()
    if suffix == ".jks":
        return [_unknown(location, "Java KeyStore (.jks): leitura prevista para a próxima versão")]
    if suffix in (".p12", ".pfx"):
        return _scan_p12(data, location)
    if b"-----BEGIN " in data:
        return _scan_pem(data, location)
    if suffix == ".pub" or NOMES.match(path.name):
        return _scan_ssh_pub(data.decode("utf-8", "replace"), location)
    if suffix in (".der", ".cer", ".crt", ".key"):
        return _scan_der(data, location)
    return []


def scan(root: str | Path) -> list[Finding]:
    root = Path(root)
    findings: list[Finding] = []
    for p in walk(root):
        if is_candidate(p):
            findings += scan_file(p, rel(p, root))
    return findings
