import pytest

from pqscan.model import Finding, Host


def test_finding_id_estavel():
    a = Finding(source="code", location="a.py:3", algorithm="RSA", primitive="pke")
    b = Finding(source="code", location="a.py:3", algorithm="RSA", primitive="pke")
    assert a.id == b.id and len(a.id) == 12


def test_finding_valida_campos():
    with pytest.raises(ValueError):
        Finding(source="xpto", location="x", algorithm="RSA", primitive="pke")
    with pytest.raises(ValueError):
        Finding(source="code", location="x", algorithm="RSA", primitive="pke", risk="GRAVE")


def test_finding_to_dict():
    d = Finding(source="tls", location="h:443", algorithm="TLSv1.2", primitive="protocol").to_dict()
    assert d["source"] == "tls" and "id" in d


@pytest.mark.parametrize("txt,host,port", [
    ("exemplo.gov.br", "exemplo.gov.br", 443),
    ("exemplo.gov.br:8443", "exemplo.gov.br", 8443),
    ("[::1]:444", "::1", 444),
    ("[::1]", "::1", 443),
])
def test_host_parse(txt, host, port):
    h = Host.parse(txt)
    assert (h.host, h.port) == (host, port)
