from pathlib import Path

from pqscan import risk
from pqscan.scanners import files

CERTS = Path(__file__).parent / "fixtures" / "certs"


def _by(findings, nome):
    return [f for f in findings if f.location.endswith(nome)]


def test_scan_certs():
    fs = risk.apply(files.scan(CERTS))
    rsa = _by(fs, "rsa2048.crt")
    assert {(f.algorithm, f.key_size) for f in rsa} == {("RSA", 2048), ("SHA-256", None)}
    assert any(f.asset_type == "certificate" and f.extra["subject"] == "CN=rsa2048.teste" for f in rsa)

    ec = _by(fs, "ecdsa-p256.der")
    assert any(f.algorithm == "ECDSA" and f.key_size == 256 and f.extra["curve"] == "secp256r1" for f in ec)

    sha1 = _by(fs, "sha1-autoassinado.pem")
    assert {f.risk for f in sha1} == {"CRITICO"}
    assert any(f.algorithm == "SHA-1" for f in sha1)
    assert any(f.algorithm == "RSA" and f.key_size == 1024 for f in sha1)


def test_chaves_sem_conteudo():
    fs = files.scan(CERTS)
    priv = _by(fs, "rsa2048.key")[0]
    assert priv.extra["material"] == "private-key" and priv.extra["fingerprint"].startswith("SHA256:")
    texto_chave = (CERTS / "rsa2048.key").read_text().splitlines()[1]
    assert all(texto_chave not in str(f.to_dict()) for f in fs)  # nunca vaza a chave


def test_ssh_e_protegida():
    fs = files.scan(CERTS)
    assert _by(fs, "id_ed25519.pub")[0].algorithm == "Ed25519"
    prot = _by(fs, "protegida.key")[0]
    assert "senha" in prot.context and prot.confidence == "baixa"


def test_location_relativa():
    fs = files.scan(CERTS)
    assert all(f.location.startswith("certs/") for f in fs)
