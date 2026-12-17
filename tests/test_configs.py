from pathlib import Path

from pqscan import risk
from pqscan.scanners import configs
from pqscan.suites import parse_cipher_suite

CFG = Path(__file__).parent / "fixtures" / "demo-repo" / "config"


def _algs(fs, arquivo):
    return {f.algorithm for f in fs if arquivo in f.location}


def test_nginx():
    fs = risk.apply(configs.scan(CFG))
    a = _algs(fs, "nginx.conf")
    assert {"TLS 1.0", "TLS 1.1", "TLS 1.2", "ECDH", "RSA", "AES-128", "3DES", "RC4"} <= a
    assert "SSL 3.0" not in a  # linha comentada


def test_sshd():
    fs = risk.apply(configs.scan(CFG))
    a = _algs(fs, "sshd_config")
    assert {"RSA", "Ed25519", "DH", "X25519", "sntrup761x25519", "AES-128", "3DES",
            "ChaCha20-Poly1305", "HMAC-MD5", "HMAC-SHA256", "SHA-1"} <= a
    dh = [f for f in fs if f.algorithm == "DH" and "sshd" in f.location][0]
    assert dh.key_size == 1024 and dh.risk == "CRITICO"


def test_openssl_cnf():
    fs = risk.apply(configs.scan(CFG))
    o = [f for f in fs if "openssl.cnf" in f.location]
    assert any(f.algorithm == "RSA" and f.key_size == 1024 and f.risk == "CRITICO" for f in o)
    assert any(f.algorithm == "SHA-1" and f.risk == "CRITICO" for f in o)
    assert any(f.algorithm == "TLS 1.0" for f in o)


def test_yaml_env():
    fs = risk.apply(configs.scan(CFG))
    assert {"RSA", "MD5", "AES-256"} <= _algs(fs, "app.yaml")
    assert {"ECDSA", "SHA-1"} <= _algs(fs, ".env")


def test_suites():
    assert ("3DES", "block-cipher") in parse_cipher_suite("DES-CBC3-SHA")
    assert ("RSA", "pke") in parse_cipher_suite("AES256-SHA")  # sem PFS
    p = parse_cipher_suite("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")
    assert ("ECDH", "key-agree") in p and ("ECDSA", "signature") in p and ("AES-256", "block-cipher") in p
    assert parse_cipher_suite("TLS_AES_256_GCM_SHA384") == [("AES-256", "ae")]
    assert parse_cipher_suite("!aNULL") == []
