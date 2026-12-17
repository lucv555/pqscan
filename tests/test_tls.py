import socket
import ssl
import threading
from pathlib import Path

import pytest

from pqscan import risk
from pqscan.model import Host
from pqscan.scanners import tls

CERTS = Path(__file__).parent / "fixtures" / "certs"


@pytest.fixture(scope="module")
def servidor():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERTS / "rsa2048.crt", CERTS / "rsa2048.key")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    parar = threading.Event()

    def loop():
        sock.settimeout(0.2)
        while not parar.is_set():
            try:
                c, _ = sock.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(c, server_side=True) as s:
                    s.settimeout(1)
                    try:
                        s.recv(1)
                    except OSError:
                        pass
            except (OSError, ssl.SSLError):
                pass

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    yield sock.getsockname()[1]
    parar.set()
    sock.close()


def test_scan_host_local(servidor):
    r = tls.scan_host(Host("127.0.0.1", servidor), timeout=3, openssl_bin="/nao/existe")
    assert r.ok, r.erro
    assert r.versao == "TLS 1.3"
    assert r.cert_algoritmo == "RSA" and r.cert_bits == 2048
    assert r.cert_hash == "SHA-256"
    assert r.pqc == "nao_verificado"
    fs = risk.apply(r.findings)
    assert any(f.algorithm == "RSA" and f.asset_type == "certificate" for f in fs)
    assert any(f.algorithm == "ECDH" and f.confidence == "baixa" for f in fs)
    assert all(f.location == f"127.0.0.1:{servidor}" for f in fs)


def test_scan_paralelo_e_host_fora(servidor):
    rs = tls.scan([Host("127.0.0.1", servidor), Host("127.0.0.1", 1)], timeout=2, testar_legado=False)
    assert rs[0].ok and not rs[1].ok and rs[1].erro


@pytest.mark.parametrize("saida,grupo", [
    ("Negotiated TLS1.3 group: X25519MLKEM768\n", "X25519MLKEM768"),
    ("Server Temp Key: X25519, 253 bits\n", "X25519"),
    ("Peer Temp Key: ECDH, prime256v1, 256 bits\n", "ECDH"),
    ("nada\n", None),
])
def test_parse_group(saida, grupo):
    assert tls.parse_group(saida) == grupo


def test_openssl_inexistente():
    assert tls.openssl_version("/nao/existe") is None
    assert tls.probe_pqc("x", 443, 1, "/nao/existe") == ("nao_verificado", None)


def test_read_hosts(tmp_path):
    f = tmp_path / "hosts.txt"
    f.write_text("# comentário\nexemplo.gov.br\nportal.exemplo:8443  # interno\n\n", encoding="utf-8")
    assert [str(h) for h in tls.read_hosts_file(f)] == ["exemplo.gov.br:443", "portal.exemplo:8443"]


# Teste real do híbrido pós-quântico: só roda se PQSCAN_OPENSSL35 apontar para um OpenSSL >= 3.5.
import os  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402

OSSL35 = os.environ.get("PQSCAN_OPENSSL35")


@pytest.mark.skipif(not (OSSL35 and tls.openssl_supports_pqc(OSSL35)), reason="OpenSSL 3.5+ não disponível")
@pytest.mark.parametrize("grupos,esperado", [("X25519MLKEM768:X25519", "sim"), ("X25519", "nao")])
def test_pqc_real(grupos, esperado):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); porta = s.getsockname()[1]; s.close()
    p = subprocess.Popen([OSSL35, "s_server", "-accept", str(porta), "-cert", str(CERTS / "rsa2048.crt"),
                          "-key", str(CERTS / "rsa2048.key"), "-groups", grupos, "-www", "-quiet"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.8)
        r = tls.scan_host(Host("127.0.0.1", porta), timeout=3, openssl_bin=OSSL35, testar_legado=False)
        assert r.pqc == esperado
        fs = risk.apply(r.findings)
        if esperado == "sim":
            assert any(f.algorithm == "X25519MLKEM768" and f.risk == "OK" for f in fs)
        else:
            assert r.grupo == "X25519"
            assert any(f.algorithm == "X25519" and f.risk == "ALTO" for f in fs)
    finally:
        p.terminate()
