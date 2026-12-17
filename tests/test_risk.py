import pytest

from pqscan import risk
from pqscan.algorithms import normalize
from pqscan.config import Config
from pqscan.model import Asset, Finding


@pytest.mark.parametrize("raw,canon", [
    ("sha1", "SHA-1"), ("SHA-1", "SHA-1"), ("md5", "MD5"), ("DESede", "3DES"),
    ("TripleDES", "3DES"), ("ARC4", "RC4"), ("RS256", "RSA"), ("ES256", "ECDSA"),
    ("HS256", "HMAC-SHA256"), ("SHA256withRSA", "RSA"), ("aes-128-ecb", "AES-ECB"),
    ("AES/ECB/PKCS5Padding", "AES-ECB"), ("aes-256-gcm", "AES-256"), ("TLSv1.1", "TLS 1.1"),
    ("x25519mlkem768", "X25519MLKEM768"), ("ML-KEM-768", "ML-KEM-768"), ("kyber768", "ML-KEM-768"),
    ("ssh-rsa", "RSA"), ("ecdsa-sha2-nistp256", "ECDSA"), ("des", "DES"),
])
def test_normalize(raw, canon):
    assert normalize(raw) == canon


@pytest.mark.parametrize("alg,prim,size,esperado", [
    ("MD5", "hash", None, "CRITICO"),
    ("SHA-1", "signature", None, "CRITICO"),
    ("SHA-1", "hash", None, "ALTO"),
    ("RSA", "pke", 1024, "CRITICO"),
    ("RSA", "pke", 2048, "ALTO"),
    ("ECDSA", "signature", 256, "ALTO"),
    ("AES-128", "block-cipher", None, "MEDIO"),
    ("AES-256", "block-cipher", None, "OK"),
    ("ML-KEM-768", "kem", None, "OK"),
    ("TLS 1.0", "protocol", None, "CRITICO"),
    ("TLS 1.2", "protocol", None, "MEDIO"),
])
def test_base_risk(alg, prim, size, esperado):
    assert risk.base_risk(alg, prim, size)[0] == esperado


def test_prioridade_mosca():
    cfg = Config(ativos=[Asset(match="sistema-a", exposicao="internet", sensibilidade="saude",
                               vida_util_anos=20)], anos_ate_quantico=10, anos_para_migrar=5)
    f = Finding(source="code", location="sistema-a/app.py:3", algorithm="RSA", primitive="pke", key_size=2048)
    risk.prioritize(f, cfg)
    assert f.risk == "ALTO" and f.quantum_vulnerable
    assert f.priority == 3 + 3  # ALTO + internet + saúde + Mosca
    assert f.asset == "sistema-a"
    outro = Finding(source="code", location="sistema-b/app.py:3", algorithm="RSA", primitive="pke")
    risk.prioritize(outro, cfg)
    assert outro.priority == 3


def test_ok_sem_prioridade():
    f = risk.prioritize(Finding(source="code", location="x", algorithm="AES-256", primitive="ae"), Config())
    assert f.priority == 0 and f.recommendation


def test_nota_prontidao():
    fs = [Finding(source="code", location=str(i), algorithm="MD5", primitive="hash", risk="CRITICO") for i in range(3)]
    assert risk.readiness_score(fs, 1) == 70
    assert risk.readiness_score(fs, 3) == 90
    assert risk.readiness_score(fs * 10, 1) == 0
