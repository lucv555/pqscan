"""Problemas achados no primeiro teste em projetos reais no Windows."""
import shutil
import sys
from pathlib import Path

import pytest

from pqscan import risk
from pqscan.config import Config
from pqscan.pipeline import scan_code_target
from pqscan.scanners import semgrep_engine


def _scan(p):
    return risk.apply(scan_code_target(str(p), motor="regex")[0], Config())


def test_ignora_virtualenvs_e_trust_store(tmp_path):
    certifi = pytest.importorskip("certifi")
    proj = tmp_path / "proj"
    for d in (".venv-linux/lib", "venv311", "qualquer/lib"):
        (proj / d).mkdir(parents=True)
    (proj / "qualquer" / "pyvenv.cfg").write_text("home = x")
    for d in (".venv-linux/lib", "venv311", "qualquer/lib"):
        (proj / d / "x.py").write_text("import hashlib\nh = hashlib.md5(senha)\n")
    (proj / "certs").mkdir()
    shutil.copy(certifi.where(), proj / "certs" / "cacert.pem")
    (proj / "app.py").write_text("import hashlib\nh = hashlib.md5(senha)\n")
    fs = _scan(proj)
    assert {f.location.split(":")[0] for f in fs} == {"proj/app.py", "proj/certs/cacert.pem"}
    ts = [f for f in fs if f.extra.get("trust_store")]
    assert len(ts) == 1 and ts[0].risk == "BAIXO"
    assert len({f.id for f in fs}) == len(fs)


def test_md5_como_identificador_e_codigo_de_teste(tmp_path):
    proj = tmp_path / "proj"
    (proj / "benchmarks").mkdir(parents=True)
    (proj / "app.py").write_text(
        "import hashlib\n"
        "run_id = hashlib.md5(nome.encode()).hexdigest()\n"
        "x = hashlib.md5(dados, usedforsecurity=False)\n"
        "assinatura = hashlib.md5(segredo + msg).hexdigest()\n")
    (proj / "benchmarks" / "b.py").write_text("import hashlib\nh = hashlib.md5(segredo)\n")
    fs = {f.location.split("/", 1)[1]: f for f in _scan(proj)}
    assert fs["app.py:2"].risk == "BAIXO" and fs["app.py:3"].risk == "BAIXO"
    assert fs["app.py:4"].risk == "CRITICO"
    assert risk.RISK_ORDER[fs["benchmarks/b.py:2"].risk] == risk.RISK_ORDER["CRITICO"] - 1


def test_semgrep_do_venv_sem_ativar(tmp_path, monkeypatch):
    bindir = tmp_path / "venv" / "Scripts"
    bindir.mkdir(parents=True)
    exe = bindir / ("semgrep.exe" if sys.platform == "win32" else "semgrep")
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", "/nao-existe")
    monkeypatch.setattr(semgrep_engine.sys, "executable", str(tmp_path / "venv" / "python"))
    assert Path(semgrep_engine.executavel()).resolve() == exe.resolve()


def test_nosec_e_hash_cortado(tmp_path):
    proj = tmp_path / "proj"
    (proj / "cache").mkdir(parents=True)
    (proj / "a.py").write_text(
        "import hashlib\n"
        "k = hashlib.md5(texto.encode()).hexdigest()[:16]\n"
        "h = hashlib.md5(segredo)  # nosec B324\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # nosec\n")
    (proj / "cache" / "c.py").write_text("import hashlib\nh = hashlib.md5(x)\n")
    fs = {f.location.split("/", 1)[1]: f.risk for f in _scan(proj)}
    assert fs == {"a.py:2": "BAIXO", "a.py:3": "BAIXO", "a.py:5": "ALTO", "cache/c.py:2": "BAIXO"}
