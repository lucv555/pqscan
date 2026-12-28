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


def test_chave_pos_quantica_e_reconhecida(tmp_path):
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import mldsa

    pem = mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes(
        ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
    (tmp_path / "nova.pem").write_bytes(pem)
    f = files.scan(tmp_path)[0]
    assert (f.algorithm, f.primitive) == ("ML-DSA-65", "signature")


def test_dsa_continua_reconhecida_sem_aviso(tmp_path, recwarn):
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import dsa

    pem = dsa.generate_private_key(1024).public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
    (tmp_path / "velha.pem").write_bytes(pem)
    recwarn.clear()
    assert files.scan(tmp_path)[0].algorithm == "DSA"
    assert not recwarn.list
    assert files._antigo("modulo_removido", "X") == ()
