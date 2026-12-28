"""AES, HMAC, PBKDF2 e hashes em Python e Go, nos dois motores."""
import pytest

from pqscan import risk
from pqscan.scanners import code, semgrep_engine

PY = {
    "import hashlib\nh = hashlib.sha256(d)": {"SHA-256"},
    "import hashlib\nh = hashlib.sha3_256(d)": {"SHA3"},
    "import hashlib\nh = hashlib.blake2b(d)": {"BLAKE2"},
    "import hashlib\nh = hashlib.new('sha512', d)": {"SHA-512"},
    "from Crypto.Hash import SHA256\nh = SHA256.new(d)": {"SHA-256"},
    "from Crypto.Hash import MD5\nh = MD5.new()": {"MD5"},
    "import hmac, hashlib\nm = hmac.new(k, d, hashlib.sha256)": {"HMAC-SHA256"},
    "import hmac\nm = hmac.new(k, d, digestmod='sha384')": {"HMAC-SHA384"},
    "import hmac\nm = hmac.new(k, d, 'md5')": {"HMAC-MD5"},
    "import hmac\nm = hmac.digest(k, d, 'sha1')": {"HMAC-SHA1"},
    "import hmac\nm = hmac.new(k, d, escolhido)": {"HMAC"},
    "from Crypto.Hash import HMAC, SHA256\nm = HMAC.new(k, digestmod=SHA256)": {"HMAC-SHA256"},
    "from cryptography.hazmat.primitives import hashes, hmac\nm = hmac.HMAC(k, hashes.SHA256())": {"HMAC-SHA256", "SHA-256"},
    "import hashlib\nk = hashlib.pbkdf2_hmac('sha256', s, sal, 600000)": {"PBKDF2"},
    "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\nk = PBKDF2HMAC(algorithm=alg, length=32, salt=s, iterations=n)": {"PBKDF2"},
    "from Crypto.Protocol.KDF import PBKDF2\nk = PBKDF2(senha, sal, 32)": {"PBKDF2"},
    "from cryptography.hazmat.primitives.ciphers import algorithms\nc = algorithms.AES(k)": {"AES"},
    "from cryptography.hazmat.primitives.ciphers import algorithms\nc = algorithms.AES256(k)": {"AES-256"},
    "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nc = AESGCM(k)": {"AES"},
    "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nk = AESGCM.generate_key(bit_length=128)": {"AES-128"},
    "from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_GCM)": {"AES"},
    "from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_ECB)": {"AES-ECB"},
    "from cryptography.fernet import Fernet\nf = Fernet(k)": {"AES-128"},
    # iscas: nada de criptografia aqui
    "sha256 = calcular(arquivo)\nhmac_key = 'x'\naes = None": set(),
    "# hashlib.sha256(d) e AES.new(k, AES.MODE_ECB)\nx = 1": set(),
    "from modelos import Pedido\np = Pedido.new(k)\nq = fila.new('sha256')": set(),
}
GO = {
    "h := sha256.New()": {"SHA-256"},
    "h := sha256.Sum256(d)": {"SHA-256"},
    "h := sha512.New384()": {"SHA-384"},
    "h := sha512.Sum512(d)": {"SHA-512"},
    "h := sha3.New256()": {"SHA3"},
    "h := blake2b.Sum256(d)": {"BLAKE2"},
    "m := hmac.New(sha256.New, k)": {"HMAC-SHA256"},
    "m := hmac.New(sha512.New384, k)": {"HMAC-SHA384"},
    "m := hmac.New(sha1.New, k)": {"HMAC-SHA1"},
    "m := hmac.New(escolhido, k)": {"HMAC"},
    "k := pbkdf2.Key(s, sal, 600000, 32, sha256.New)": {"PBKDF2"},
    "c, err := aes.NewCipher(k)": {"AES"},
    "sha256 := calcular(a)\nif !hmac.Equal(a, b) { return }": set(),
    "x := 1 // aes.NewCipher(k)": None,  # comentário no fim da linha: só o Semgrep sabe ignorar
}
SO_SEMGREP = {  # exigem entender os imports ou a chamada inteira
    "from hashlib import sha256\nh = sha256(d)": {"SHA-256"},
    "import hashlib as hl\nh = hl.sha256(d)": {"SHA-256"},
    "import hmac\nfrom hashlib import sha256\nm = hmac.new(k, d, sha256)": {"HMAC-SHA256"},
    "import hmac, hashlib\nm = hmac.new(\n    k,\n    d,\n    hashlib.sha256,\n)": {"HMAC-SHA256"},
    "from Crypto.Cipher import AES\nc = AES.new(\n    k,\n    AES.MODE_ECB,\n)": {"AES-ECB"},
    "ajuda = 'use hashlib.sha256(d) e hmac.new(k, d, x)'": set(),
}


def achados(tmp_path, casos: dict, ext: str, motor: str) -> dict:
    trechos = list(casos)
    for n, t in enumerate(trechos):
        texto = "package main\n\nfunc f() {\n\t" + t.replace("\n", "\n\t") + "\n}\n" if ext == "go" else t + "\n"
        (tmp_path / f"a{n:03d}.{ext}").write_text(texto, encoding="utf-8")
    por: dict[str, set] = {t: set() for t in trechos}
    for f in risk.apply(code.scan(tmp_path, motor=motor)):
        por[trechos[int(f.location.split("/a")[-1][:3])]].add(f.algorithm)
    return por


MOTORES = ["regex", pytest.param("semgrep", marks=pytest.mark.skipif(
    not semgrep_engine.disponivel(), reason="Semgrep não instalado"))]


@pytest.mark.parametrize("motor", MOTORES)
@pytest.mark.parametrize("ext,casos", [("py", PY), ("go", GO)])
def test_encontra_criptografia_simetrica(tmp_path, motor, ext, casos):
    esperado = {t: a for t, a in casos.items() if a is not None}
    if motor == "semgrep":
        esperado = {t: a or set() for t, a in casos.items()}
    assert achados(tmp_path, esperado, ext, motor) == esperado


@pytest.mark.skipif(not semgrep_engine.disponivel(), reason="Semgrep não instalado")
def test_semgrep_entende_imports_e_chamadas_longas(tmp_path):
    assert achados(tmp_path, SO_SEMGREP, "py", "semgrep") == SO_SEMGREP


def test_uso_seguro_nao_baixa_a_nota(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib, hmac\nh = hashlib.sha256(d)\nm = hmac.new(k, d, hashlib.sha256)\n"
                                   "p = hashlib.pbkdf2_hmac('sha256', s, sal, 600000)\n", encoding="utf-8")
    fs = risk.apply(code.scan(tmp_path, motor="regex"))
    assert len(fs) == 3 and {f.risk for f in fs} <= {"BAIXO", "OK"}
    assert risk.readiness_score(fs) == 100
