"""Nenhum relatório pode levar senha, dado pessoal ou caminho privado do código analisado.

Todos os marcadores abaixo são inventados. Se um deles aparecer em qualquer arquivo de saída, o teste falha.
"""
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

from pqscan import privacidade
from pqscan.cli import app
from pqscan.model import Finding
from pqscan.output import jsonout
from pqscan.pipeline import ScanResult, compare, impressao, scan_code_target
from pqscan.scanners import semgrep_engine

runner = CliRunner()
MOTORES = ["regex", pytest.param("semgrep", marks=pytest.mark.skipif(
    not semgrep_engine.disponivel(), reason="Semgrep não instalado"))]

ARQUIVOS = {
    "a.py": (
        'import hashlib\n'
        'a = hashlib.md5("MARCADOR-01".encode()).hexdigest()\n'
        'b = hashlib.sha1(b"MARCADOR_02")  # avisar MARCADOR03@exemplo.test, CPF 000.000.001-91\n'
        "c = hashlib.md5(f'MARCADOR04{a}'.encode()); senha = \"MARCADOR 05\"\n"
        'd = hashlib.md5(bytes([77, 65, 82, 67, 65, 68, 79, 82, 48, 54]))\n'
        'e = hashlib.md5(b"x"); cpf = 11144477735\n'
    ),
    "B.java": 'class B { void f() throws Exception { Cipher c = Cipher.getInstance("DES"); String p = "MARCADOR07"; } }\n',
    "s.js": 'const h = crypto.createHash("md5").update(`MARCADOR08 ${x}`).digest("hex"); /* MARCADOR09 */\n',
    "m.go": 'package m\nimport "crypto/md5"\nvar h = md5.Sum([]byte("MARCADOR10")) // MARCADOR11\n',
    "C.cs": 'class C { void F() { var m = MD5.Create(); var p = "MARCADOR12"; } }\n',
    ".env": "JWT_ALG=RS256 JWT_SECRET=MARCADOR13\n",
    "c.json": '{"algorithm":"md5","password":"MARCADOR14","url":"https://u:MARCADOR15@exemplo.test"}\n',
    "d.yaml": "password_hash: md5:MARCADOR16\n",
    "n.conf": 'ssl_protocols TLSv1; proxy_set_header Authorization "MARCADOR17"; # MARCADOR18\n',
    "sshd_config": "HostKey /home/MARCADOR19/.ssh/ssh_host_rsa_key\n",
    "package.json": '{"dependencies":{"node-rsa":"git+https://MARCADOR20@exemplo.test/x.git"}}\n',
}
PROIBIDO = re.compile(r"MARCADOR|000\.000\.001-91|11144477735|77, 65, 82")


def _cert_pessoa(cn: str, email: str) -> bytes:
    chave = ec.generate_private_key(ec.SECP256R1())
    nome = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.EMAIL_ADDRESS, email)])
    agora = datetime.now(timezone.utc)
    c = (x509.CertificateBuilder().subject_name(nome).issuer_name(nome).public_key(chave.public_key())
         .serial_number(1).not_valid_before(agora).not_valid_after(agora + timedelta(days=1))
         .sign(chave, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def projeto(tmp_path):
    raiz = tmp_path / "PASTAPRIVADA" / "sistema"
    raiz.mkdir(parents=True)
    for nome, texto in ARQUIVOS.items():
        (raiz / nome).write_text(texto, encoding="utf-8")
    (raiz / "pessoa.pem").write_bytes(_cert_pessoa("MARCADOR FICTICIO DA SILVA:00000000191", "MARCADOR@exemplo.test"))
    return raiz


@pytest.mark.parametrize("motor", MOTORES)
def test_saidas_sem_marcadores(projeto, tmp_path, motor):
    out = tmp_path / "s"
    r = runner.invoke(app, ["code", str(projeto), "https://u:MARCADOR21@127.0.0.1:1/x.git?token=MARCADOR22",
                            "--motor", motor, "--out", str(out), "--resumo-md", str(out / "resumo.md")])
    assert r.exit_code == 0, r.output
    achados = json.loads((out / "achados.json").read_text(encoding="utf-8"))["achados"]
    com_achado = {a["location"].split("/")[1].split(":")[0] for a in achados}
    assert com_achado == {*ARQUIVOS, "pessoa.pem"}  # todo arquivo com marcador gerou achado: o teste não passa vazio
    arquivos = list(out.iterdir())
    assert len(arquivos) == 6
    for p in arquivos:
        texto = p.read_text(encoding="utf-8")
        vazou = [x for x in texto.splitlines() if PROIBIDO.search(x)]
        assert not vazou, (p.name, vazou)
        assert "PASTAPRIVADA" not in texto, p.name
    assert not PROIBIDO.search(r.output)


@pytest.mark.parametrize("linha,esperado", [
    ('Cipher.getInstance("AES/ECB/PKCS5Padding")', 'Cipher.getInstance("AES/ECB/PKCS5Padding")'),
    ("crypto.createCipheriv('des-ede3-cbc', k, iv)", "crypto.createCipheriv('des-ede3-cbc', k, iv)"),
    ('jwt.encode(p, k, algorithm="RS256")', 'jwt.encode(p, k, algorithm="RS256")'),
    ('rsa.generate_private_key(public_exponent=65537, key_size=1024)',
     'rsa.generate_private_key(public_exponent=65537, key_size=1024)'),
    ('md5("segredo ficticio")', 'md5("***")'),
    ('md5("aberta sem fim', 'md5("***'),
    ("md5('a\\'b') + x", "md5('***') + x"),
    ('new("P-256", "drip", "123456", "senha123")', 'new("P-256", "***", "***", "***")'),
    ("jwt.sign(p, k, { algorithm: 'ES256' })", "jwt.sign(p, k, { algorithm: 'ES256' })"),
])
def test_trecho_de_codigo(linha, esperado):
    f = Finding(source="code", location="r/a.py:1", algorithm="MD5", primitive="hash", context=linha)
    assert privacidade.trecho(f) == esperado


def test_texto_enorme_nao_trava():
    """Um certificado ou linha feitos para travar a limpeza não podem parar a varredura."""
    import time

    inicio = time.monotonic()
    for t in ("a." * 20000, "x" * 40000 + "=", "CN=" + "a" * 40000, "a@" * 20000):
        privacidade.trecho(Finding(source="code", location="r/a.py:1", algorithm="MD5", primitive="hash", context=t))
    assert time.monotonic() - inicio < 5


def test_empresa_no_certificado_continua_legivel():
    assert privacidade.texto("CN=EMPRESA EXEMPLO:00000000000191,O=ICP-Brasil") == "CN=EMPRESA EXEMPLO:00000000000191,O=ICP-Brasil"


def test_caminhos_de_usuario_sao_encurtados():
    assert privacidade.texto(r"C:\Users\fulano\x.pem") == r"~\x.pem"
    assert privacidade.texto("/home/fulano/x /Users/fulano/y") == "~/x ~/y"


def test_supressao_por_id_antigo_continua_valendo(tmp_path):
    """Ids gravados no .pqscanignore por versões anteriores usavam a linha original."""
    linha = 'h = hashlib.md5("MARCADOR-ANTIGO")'
    (tmp_path / "a.py").write_text("import hashlib\n" + linha + "\n")
    antigo = Finding(source="code", location=f"{tmp_path.name}/a.py:2", algorithm="MD5", primitive="hash", context=linha)
    fs, _ = scan_code_target(str(tmp_path), motor="regex")
    assert fs[0].id != antigo.id
    (tmp_path / ".pqscanignore").write_text(f"id:{antigo.id}\n")
    assert scan_code_target(str(tmp_path), motor="regex") == ([], 1)
    (tmp_path / ".pqscanignore").write_text(f"id:{fs[0].id}\n")
    assert scan_code_target(str(tmp_path), motor="regex") == ([], 1)


def test_comparacao_aceita_achados_json_antigo(tmp_path):
    linha = 'h = hashlib.md5("MARCADOR-ANTIGO")'
    (tmp_path / "a.py").write_text("import hashlib\n" + linha + "\n")
    antigo = Finding(source="code", location=f"{tmp_path.name}/a.py:2", algorithm="MD5", primitive="hash", context=linha)
    fs, _ = scan_code_target(str(tmp_path), motor="regex")
    assert compare(ScanResult(findings=fs), {impressao(antigo)}) == 1


def test_proprios_relatorios_nao_viram_achados(tmp_path):
    """Fluxo do README: `--out base` dentro do projeto e depois `--comparar-com base/achados.json`."""
    (tmp_path / "a.py").write_text("import hashlib\nh = hashlib.md5(s)\n")
    base = tmp_path / "base"
    assert runner.invoke(app, ["code", str(tmp_path), "--motor", "regex", "--out", str(base)]).exit_code == 0
    r = runner.invoke(app, ["code", str(tmp_path), "--motor", "regex", "--out", str(tmp_path / "s2"),
                            "--comparar-com", str(base / "achados.json"), "--falhar-em", "MEDIO"])
    assert r.exit_code == 0, r.output
    assert json.loads((tmp_path / "s2" / "achados.json").read_text(encoding="utf-8"))["achados"] == []
    assert len(jsonout.load_impressoes(base / "achados.json")) == 1


def test_configuracao_json_comum_continua_analisada(tmp_path):
    (tmp_path / "achados.json").write_text('{"algorithm": "md5"}')
    assert [f.algorithm for f in scan_code_target(str(tmp_path), motor="regex")[0]] == ["MD5"]


def test_exemplos_publicados_sem_dados_privados():
    raiz = Path(__file__).parents[1]
    ruim = re.compile(r"[A-Za-z]:\\+Users\\+|/home/\w|/Users/\w|/tmp/|[\w.]+@(gmail|hotmail|outlook|yahoo)\.")
    for p in (raiz / "docs").rglob("*"):
        if p.suffix in (".md", ".json", ".csv", ".html", ".yaml", ".yml"):
            m = ruim.search(p.read_text(encoding="utf-8-sig"))
            assert not m, (p.name, m)
