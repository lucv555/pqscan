"""Chamadas com o nome completo da classe, sem import: javax.crypto.Mac.getInstance(...)."""
import pytest

from pqscan.scanners import code, semgrep_engine

JAVA = {
    'java.security.KeyPairGenerator.getInstance("RSA")': "RSA",
    'javax.crypto.Cipher.getInstance("DES/ECB/PKCS5Padding")': "DES",
    'java.security.MessageDigest.getInstance("MD5")': "MD5",
    'java.security.Signature.getInstance("SHA256withRSA")': "RSA SHA-256",
    'javax.crypto.KeyGenerator.getInstance("DESede")': "3DES",
    'javax.crypto.KeyAgreement.getInstance("ECDH")': "ECDH",
    'javax.net.ssl.SSLContext.getInstance("TLSv1")': "TLS 1.0",
    'javax.crypto.Mac.getInstance("HmacSHA256")': "HMAC-SHA256",
    'javax.crypto.Mac.getInstance(nome)': "HMAC",
    'javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")': "PBKDF2",
}
SO_JAVA = {"new org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator()": "PBKDF2",
           "new org.springframework.security.crypto.password.Pbkdf2PasswordEncoder()": "PBKDF2"}
C = "System.Security.Cryptography."
CS = {
    f"{C}RSA.Create(2048)": "RSA",
    f"{C}RSA.Create()": "RSA",
    f"new {C}RSACryptoServiceProvider(1024)": "RSA",
    f"{C}ECDsa.Create()": "ECDSA",
    f"{C}ECDiffieHellman.Create()": "ECDH",
    f"{C}DSA.Create()": "DSA",
    f"{C}MD5.Create()": "MD5",
    f"{C}MD5.HashData(d)": "MD5",
    f"new {C}MD5CryptoServiceProvider()": "MD5",
    f"{C}SHA1.HashData(d)": "SHA-1",
    f"new {C}SHA1Managed()": "SHA-1",
    f"{C}TripleDES.Create()": "3DES",
    f"{C}DES.Create()": "DES",
    f"{C}RC2.Create()": "RC2",
    f"{C}CipherMode.ECB": "AES-ECB",
    "System.Security.Authentication.SslProtocols.Tls11": "TLS 1.1",
    f"new {C}HMACSHA256(k)": "HMAC-SHA256",
    f"{C}HMACSHA256.HashData(k, d)": "HMAC-SHA256",
    f"{C}Rfc2898DeriveBytes.Pbkdf2(s, k, 1, h, 32)": "PBKDF2",
}
MOLDE = {"java": "class A {{ void f() throws Exception {{\nObject x = {};\n}} }}\n",
         "kt": "fun f() {{\nval x = {}\n}}\n",
         "cs": "class A {{ void F() {{\nvar x = {};\n}} }}\n"}


@pytest.mark.parametrize("motor", ["regex", pytest.param("semgrep", marks=pytest.mark.skipif(
    not semgrep_engine.disponivel(), reason="Semgrep não instalado"))])
@pytest.mark.parametrize("ext,casos", [("java", JAVA | SO_JAVA), ("kt", JAVA), ("cs", CS)])
def test_encontra_nome_completo(tmp_path, motor, ext, casos):
    trechos = list(casos)
    for n, t in enumerate(trechos):
        (tmp_path / f"a{n:03d}.{ext}").write_text(MOLDE[ext].format(t), encoding="utf-8")
    por: dict[str, list] = {t: [] for t in trechos}
    for f in code.scan(tmp_path, motor=motor):
        por[trechos[int(f.location.split("/a")[-1][:3])]].append(f.algorithm)
    por = {t: sorted(a) for t, a in por.items()}
    assert por == {t: a.split(" ") if ext != "cs" and "Signature" in t else [a] for t, a in casos.items()}
