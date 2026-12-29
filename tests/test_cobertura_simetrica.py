"""AES, HMAC, PBKDF2 e hashes em Python e Go; HMAC e PBKDF2 em Java, JavaScript e C#; assinaturas em C#. Nos dois motores."""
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
JAVA = {
    'Mac m = Mac.getInstance("HmacSHA256");': {"HMAC-SHA256"},
    'Mac m = Mac.getInstance("HmacSHA512", "BC");': {"HMAC-SHA512"},
    'Mac m = Mac.getInstance("HmacSHA1");': {"HMAC-SHA1"},
    'Mac m = Mac.getInstance(escolhido());': {"HMAC"},
    'String s = HmacUtils.hmacSha256Hex(k, d);': {"HMAC-SHA256"},
    'HmacUtils h = new HmacUtils(HmacAlgorithms.HMAC_SHA_384, k);': {"HMAC-SHA384"},
    'Algorithm a = Algorithm.HMAC256(k);': {"HMAC-SHA256"},
    'String t = Jwts.builder().signWith(SignatureAlgorithm.HS512, k).compact();': {"HMAC-SHA512"},
    'SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");': {"PBKDF2"},
    'PasswordEncoder p = new Pbkdf2PasswordEncoder(k, 16, 310000, 256);': {"PBKDF2"},
    # iscas
    'Mac m = Mac.getInstance("AESCMAC");': set(),
    'SecretKeyFactory f = SecretKeyFactory.getInstance("scrypt");': set(),
    'String hmac = calcular(d);\nint pbkdf2 = 0;': set(),
    '// Mac.getInstance("HmacSHA256")\nint x = 1;': set(),
}
JS = {
    "const m = crypto.createHmac('sha256', k).update(d).digest('hex')": {"HMAC-SHA256"},
    "const { createHmac } = require('crypto')\nconst m = createHmac('SHA512', k)": {"HMAC-SHA512"},
    "const m = crypto.createHmac(escolhido, k)": {"HMAC"},
    "const m = CryptoJS.HmacSHA256(d, k)": {"HMAC-SHA256"},
    "const k = await crypto.subtle.importKey('raw', b, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])": {"HMAC-SHA256"},
    "const k = await crypto.subtle.generateKey({ name: 'HMAC', hash: { name: 'SHA-384' } }, true, ['sign'])": {"HMAC-SHA384"},
    "const s = await crypto.subtle.sign('HMAC', k, d)": {"HMAC"},
    "crypto.pbkdf2(s, sal, 600000, 32, 'sha256', cb)": {"PBKDF2"},
    "const k = crypto.pbkdf2Sync(s, sal, 600000, 32, 'sha256')": {"PBKDF2"},
    "const k = CryptoJS.PBKDF2(s, sal, { keySize: 8 })": {"PBKDF2"},
    "const k = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' }, b, 256)": {"PBKDF2"},
    "const k = await crypto.subtle.importKey('raw', b, 'PBKDF2', false, ['deriveKey'])": {"PBKDF2"},
    "const t = await new SignJWT(p).setProtectedHeader({ alg: 'HS256' }).sign(k)": {"HMAC-SHA256"},
    # iscas
    "const hmac = calcular(d); const x = { name: 'HMACIA', hash: 'abc' }": set(),
    "// crypto.createHmac('sha256', k)\nconst pbkdf2 = null": set(),
}
CS = {
    "using var h = new HMACSHA256(k);": {"HMAC-SHA256"},
    "var m = HMACSHA512.HashData(k, d);": {"HMAC-SHA512"},
    "var h = new System.Security.Cryptography.HMACSHA1(k);": {"HMAC-SHA1"},
    "HMACSHA256 h = new(k);": {"HMAC-SHA256"},
    "var h = new HMACMD5(k);": {"HMAC-MD5"},
    "var c = new SigningCredentials(k, SecurityAlgorithms.HmacSha256Signature);": {"HMAC-SHA256"},
    "var c = new SigningCredentials(k, SecurityAlgorithms.HmacSha512);": {"HMAC-SHA512"},
    "var p = new Rfc2898DeriveBytes(s, sal, 600000, HashAlgorithmName.SHA256);": {"PBKDF2"},
    "var p = Rfc2898DeriveBytes.Pbkdf2(s, sal, 600000, HashAlgorithmName.SHA256, 32);": {"PBKDF2"},
    "var p = KeyDerivation.Pbkdf2(s, sal, KeyDerivationPrf.HMACSHA256, 600000, 32);": {"PBKDF2"},
    # SHA-2 e SHA-3
    "using var s = SHA256.Create();": {"SHA-256"},
    "var h = SHA256.HashData(d);": {"SHA-256"},
    "var h = await SHA512.HashDataAsync(d);": {"SHA-512"},
    "SHA384.TryHashData(d, saida, out _);": {"SHA-384"},
    "var s = new SHA256Managed();": {"SHA-256"},
    "var s = new SHA512CryptoServiceProvider();": {"SHA-512"},
    "var s = new SHA384Cng();": {"SHA-384"},
    "SHA256Managed s = new();": {"SHA-256"},
    "var h = SHA3_256.HashData(d);": {"SHA3"},
    "var h = System.Security.Cryptography.SHA256.HashData(d);": {"SHA-256"},
    "var s = new System.Security.Cryptography.SHA256Managed();": {"SHA-256"},
    "var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);": {"SHA-256"},
    "var h = IncrementalHash.CreateHash(HashAlgorithmName.MD5);": {"MD5"},
    "var h = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, k);": {"HMAC-SHA256"},
    "var h = HashAlgorithm.Create(\"SHA256\");": {"SHA-256"},
    "var h = HashAlgorithm.Create(\"MD5\");": {"MD5"},
    "var h = CryptoConfig.CreateFromName(\"SHA512\");": {"SHA-512"},
    "var h = CryptoConfig.CreateFromName(\"System.Security.Cryptography.SHA1\");": {"SHA-1"},
    "var h = HMAC.Create(\"System.Security.Cryptography.HMACSHA256\");": {"HMAC-SHA256"},
    "var a = SymmetricAlgorithm.Create(\"TripleDES\");": {"3DES"},
    "var s = new Sha256Digest();": {"SHA-256"},
    "var a = new HMACSHA256Algorithm();": {"HMAC-SHA256"},
    # AES
    "using var a = Aes.Create();": {"AES"},
    "var a = new AesManaged();": {"AES"},
    "var a = new AesCryptoServiceProvider { KeySize = 256 };": {"AES"},
    "var a = new AesCng();": {"AES"},
    "using var g = new AesGcm(k, 16);": {"AES"},
    "using var g = new System.Security.Cryptography.AesGcm(k);": {"AES"},
    "using var g = new AesCcm(k);": {"AES"},
    "AesGcm g = new(k, 16);": {"AES"},
    "using var a = System.Security.Cryptography.Aes.Create();": {"AES"},
    "var a = new RijndaelManaged();": {"AES"},
    "var a = Rijndael.Create();": {"AES"},
    "var a = SymmetricAlgorithm.Create(\"AES\");": {"AES"},
    "var a = new AesEngine();": {"AES"},
    "var c = new EncryptingCredentials(k, SecurityAlgorithms.Aes256KW, SecurityAlgorithms.Aes256CbcHmacSha512);": {"AES-256"},
    "var c = SecurityAlgorithms.Aes128Gcm;": {"AES-128"},
    # iscas
    "// SHA256.Create() e Aes.Create()\nint sha256 = 0;": set(),
    "var aes = Montar(d);\nvar x = Sha256Hash(d);": set(),
    "var n = HashAlgorithmName.SHA256;": set(),
    "var hmacSha256 = Calcular(d);\nint pbkdf2 = 0;": set(),
    "// new HMACSHA256(k)\nint x = 1;": set(),
}
CS_ASSINATURA = {
    # tokens de login (JWT): Microsoft.IdentityModel, JWT.Net, jose-jwt, IdentityServer e OpenIddict
    "var c = new SigningCredentials(k, SecurityAlgorithms.RsaSha256);": {"RSA"},
    "var c = new SigningCredentials(k, SecurityAlgorithms.RsaSha512Signature);": {"RSA"},
    "var c = new SigningCredentials(k, SecurityAlgorithms.RsaSsaPssSha256);": {"RSA"},
    "var c = new SigningCredentials(k, SecurityAlgorithms.EcdsaSha256);": {"ECDSA"},
    "var c = new SigningCredentials(k, SecurityAlgorithms.EcdsaSha384Signature);": {"ECDSA"},
    "var c = new SigningCredentials(k, Microsoft.IdentityModel.Tokens.SecurityAlgorithms.RsaSha256);": {"RSA"},
    "var c = new EncryptingCredentials(k, SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512);": {"RSA", "AES-256"},
    "var a = SecurityAlgorithms.RsaPKCS1;": {"RSA"},
    "var a = SecurityAlgorithms.EcdhEsA256kw;": {"ECDH"},
    "var c = new SigningCredentials(k, \"RS256\");": {"RSA"},
    "var c = new SigningCredentials(k, \"ES256\");": {"ECDSA"},
    "var c = new SigningCredentials(k, \"HS256\");": {"HMAC-SHA256"},
    "var k = new RsaSecurityKey(p);": {"RSA"},
    "var k = new ECDsaSecurityKey(e);": {"ECDSA"},
    "var k = new RsaSecurityKey(p) { KeyId = i };": {"RSA"},
    "var k = new ECDsaSecurityKey(e) { KeyId = i };": {"ECDSA"},
    "var a = new RS256Algorithm(cert);": {"RSA"},
    "var a = new ES256Algorithm(pub, priv);": {"ECDSA"},
    "var t = JWT.Encode(p, k, JwsAlgorithm.RS256);": {"RSA"},
    "var t = JWT.Encode(p, k, JwsAlgorithm.PS512);": {"RSA"},
    "var t = JWT.Encode(p, k, JwsAlgorithm.ES384);": {"ECDSA"},
    "var t = JWT.Encode(p, k, JwsAlgorithm.HS256);": {"HMAC-SHA256"},
    "var t = JWT.Encode(p, k, JweAlgorithm.RSA_OAEP_256, e);": {"RSA"},
    "var t = JWT.Encode(p, k, JweAlgorithm.ECDH_ES, e);": {"ECDH"},
    "s.AddSigningCredential(k, IdentityServerConstants.RsaSigningAlgorithm.RS256);": {"RSA"},
    "s.AddSigningCredential(k, IdentityServerConstants.ECDsaSigningAlgorithm.ES256);": {"ECDSA"},
    "s.AddDeveloperSigningCredential();": {"RSA"},
    "o.AddEphemeralSigningKey();": {"RSA"},
    # chaves e assinaturas do .NET
    "var r = new RSACng(2048);": {"RSA"},
    "RSACryptoServiceProvider r = new(2048);": {"RSA"},
    "var r = cert.GetRSAPrivateKey();": {"RSA"},
    "var r = cert?.GetRSAPublicKey();": {"RSA"},
    "var r = cert.GetECDsaPrivateKey();": {"ECDSA"},
    "var a = chave.SignData(d, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);": {"RSA"},
    "var a = chave.Encrypt(d, RSAEncryptionPadding.OaepSHA256);": {"RSA"},
    "x.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;": {"RSA"},
    # BouncyCastle
    "var g = new RsaKeyPairGenerator();": {"RSA"},
    "var g = new ECDsaSigner();": {"ECDSA"},
    "var g = new Ed25519Signer();": {"Ed25519"},
    "var g = SignerUtilities.GetSigner(\"SHA256withRSA\");": {"RSA", "SHA-256"},
    # iscas
    "// SecurityAlgorithms.RsaSha256\nint rsa = 0;": set(),
    "var rsaSha256 = Montar(d);\nvar x = MinhasOpcoes.RsaSha256;": set(),
    "var nome = \"RS256\";": set(),
    "var p = new RsaSettings(d);\nvar e = Moeda.ES256;": set(),
}
SO_SEMGREP = {  # exigem entender os imports ou a chamada inteira
    "from hashlib import sha256\nh = sha256(d)": {"SHA-256"},
    "import hashlib as hl\nh = hl.sha256(d)": {"SHA-256"},
    "import hmac\nfrom hashlib import sha256\nm = hmac.new(k, d, sha256)": {"HMAC-SHA256"},
    "import hmac, hashlib\nm = hmac.new(\n    k,\n    d,\n    hashlib.sha256,\n)": {"HMAC-SHA256"},
    "from Crypto.Cipher import AES\nc = AES.new(\n    k,\n    AES.MODE_ECB,\n)": {"AES-ECB"},
    "ajuda = 'use hashlib.sha256(d) e hmac.new(k, d, x)'": set(),
}


MOLDE = {"go": "package main\n\nfunc f() {\n%s\n}\n", "java": "class A {\n  void f() throws Exception {\n%s\n  }\n}\n",
         "cs": "class A\n{\n  void F()\n  {\n%s\n  }\n}\n"}


def achados(tmp_path, casos: dict, ext: str, motor: str) -> dict:
    trechos = list(casos)
    for n, t in enumerate(trechos):
        texto = MOLDE.get(ext, "%s\n") % t
        (tmp_path / f"a{n:03d}.{ext}").write_text(texto, encoding="utf-8")
    por: dict[str, set] = {t: set() for t in trechos}
    for f in risk.apply(code.scan(tmp_path, motor=motor)):
        por[trechos[int(f.location.split("/a")[-1][:3])]].add(f.algorithm)
    return por


MOTORES = ["regex", pytest.param("semgrep", marks=pytest.mark.skipif(
    not semgrep_engine.disponivel(), reason="Semgrep não instalado"))]


@pytest.mark.parametrize("motor", MOTORES)
@pytest.mark.parametrize("ext,casos", [("py", PY), ("go", GO), ("java", JAVA), ("js", JS), ("ts", JS), ("cs", CS), ("cs", CS_ASSINATURA)])
def test_encontra_criptografia(tmp_path, motor, ext, casos):
    esperado = {t: a for t, a in casos.items() if a is not None}
    if motor == "semgrep":
        esperado = {t: a or set() for t, a in casos.items()}
    assert achados(tmp_path, esperado, ext, motor) == esperado


@pytest.mark.skipif(not semgrep_engine.disponivel(), reason="Semgrep não instalado")
def test_semgrep_entende_imports_e_chamadas_longas(tmp_path):
    assert achados(tmp_path, SO_SEMGREP, "py", "semgrep") == SO_SEMGREP


@pytest.mark.skipif(not semgrep_engine.disponivel(), reason="Semgrep não instalado")
def test_semgrep_segue_constante_e_texto_nao_conta(tmp_path):
    casos = {'final String ALG = "HmacSHA256";\nMac m = Mac.getInstance(ALG);': {"HMAC-SHA256"},
             'String ajuda = "use Mac.getInstance(\\"HmacSHA256\\")";': set()}
    assert achados(tmp_path, casos, "java", "semgrep") == casos


@pytest.mark.parametrize("motor", MOTORES)
def test_chamadas_em_cadeia_apontam_a_linha_certa(tmp_path, motor):
    (tmp_path / "a.cs").write_text(MOLDE["cs"] % "servicos\n  .AddDevelopmentEncryptionCertificate()\n"
                                   "  .AddDevelopmentSigningCertificate();\nvar r = cert\n  .GetRSAPrivateKey();", encoding="utf-8")
    linhas = [f.location.rsplit(":", 1)[1] for f in code.scan(tmp_path, motor=motor)]
    assert sorted(linhas) == ["6", "7", "9"]


def test_uso_seguro_nao_baixa_a_nota(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib, hmac\nh = hashlib.sha256(d)\nm = hmac.new(k, d, hashlib.sha256)\n"
                                   "p = hashlib.pbkdf2_hmac('sha256', s, sal, 600000)\n", encoding="utf-8")
    fs = risk.apply(code.scan(tmp_path, motor="regex"))
    assert len(fs) == 3 and {f.risk for f in fs} <= {"BAIXO", "OK"}
    assert risk.readiness_score(fs) == 100
