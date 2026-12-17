"""Gera os certificados/chaves de teste em tests/fixtures/certs (só para testes!).

Uso: python tests/fixtures/gerar_certs.py
"""
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

OUT = Path(__file__).parent / "certs"


def _cert(key, cn: str, h, days: int = 365):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
         .public_key(key.public_key()).serial_number(1000)
         .not_valid_before(now).not_valid_after(now + timedelta(days=days))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False))
    return b.sign(key, h)


def _pem_key(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    rsa2048 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (OUT / "rsa2048.crt").write_bytes(_cert(rsa2048, "rsa2048.teste", hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    (OUT / "rsa2048.key").write_bytes(_pem_key(rsa2048))

    p256 = ec.generate_private_key(ec.SECP256R1())
    (OUT / "ecdsa-p256.der").write_bytes(_cert(p256, "ecdsa.teste", hashes.SHA256()).public_bytes(serialization.Encoding.DER))

    # A biblioteca cryptography não assina mais com SHA-1: usamos o openssl de linha de comando.
    subprocess.run(["openssl", "req", "-x509", "-sha1", "-newkey", "rsa:1024", "-nodes",
                    "-keyout", os.devnull, "-out", str(OUT / "sha1-autoassinado.pem"),
                    "-days", "365", "-subj", "/CN=sha1.teste"], check=True, capture_output=True)

    ed = ed25519.Ed25519PrivateKey.generate()
    (OUT / "id_ed25519.pub").write_bytes(ed.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) + b" teste@pqscan\n")
    (OUT / "protegida.key").write_bytes(rsa2048.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"senha-teste")))
    print("Gerado em", OUT)


if __name__ == "__main__":
    main()
