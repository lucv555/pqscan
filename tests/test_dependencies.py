from pathlib import Path

from pqscan import risk
from pqscan.scanners import dependencies as deps

DEMO = Path(__file__).parent / "fixtures" / "demo-repo"


def _by(fs, nome):
    return [f for f in fs if f.algorithm == nome][0]


def test_demo_repo():
    fs = risk.apply(deps.scan(DEMO))
    assert _by(fs, "pycrypto").risk == "ALTO"
    assert _by(fs, "cryptography").risk == "MEDIO"  # 41 < 47
    assert _by(fs, "crypto-js").risk == "ALTO"
    assert _by(fs, "@noble/post-quantum").risk == "OK"
    assert _by(fs, "org.bouncycastle:bcprov-jdk15on").extra["versao"] == "1.70"  # resolvido de ${bc.version}
    assert _by(fs, "org.bouncycastle:bcpkix-jdk18on").risk == "MEDIO"  # 1.78.1 < 1.79
    assert _by(fs, "Go 1.22").risk == "MEDIO"
    assert _by(fs, "github.com/dgrijalva/jwt-go").risk == "ALTO"
    assert _by(fs, "Portable.BouncyCastle").risk == "MEDIO"
    assert "express" not in {f.algorithm for f in fs} and "requests" not in {f.algorithm for f in fs}
    assert all(f.source == "dependency" and f.recommendation for f in fs)


def test_versoes_novas_ok(tmp_path):
    (tmp_path / "requirements.txt").write_text("cryptography==48.0.1\nliboqs-python\n")
    (tmp_path / "go.mod").write_text("module x\n\ngo 1.24.2\n")
    (tmp_path / "build.gradle").write_text("implementation 'org.bouncycastle:bcprov-jdk18on:1.81'\n")
    fs = risk.apply(deps.scan(tmp_path))
    assert {f.algorithm: f.risk for f in fs} == {
        "cryptography": "BAIXO", "liboqs-python": "OK", "Go 1.24.2": "OK", "org.bouncycastle:bcprov-jdk18on": "BAIXO"}


def test_pyproject_e_versao_nao_fixada(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname="x"\ndependencies=["cryptography", "rsa>=4"]\n')
    fs = deps.scan(tmp_path)
    c = _by(fs, "cryptography")
    assert "não fixada" in c.context and c.confidence == "media"
    assert _by(fs, "rsa").quantum_vulnerable


def test_versao_tupla():
    assert deps.versao_tupla("^4.2.0") == (4, 2, 0)
    assert deps.versao_tupla("v3.2.0+incompatible") == (3, 2, 0)
    assert deps.versao_tupla(None) is None


def test_pom_malformado_nao_derruba_a_varredura():
    texto = "<project><properties><a>1</a><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId></dependency>"
    assert deps.parse_pom(texto) == [("org.bouncycastle:bcprov-jdk18on", None, 1)]
