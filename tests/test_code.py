from collections import Counter
from pathlib import Path

import yaml

from pqscan import risk
from pqscan.scanners import code

FIX = Path(__file__).parent / "fixtures"
DEMO = FIX / "demo-repo"


def test_regras_carregam():
    sets = code.load_rules()
    assert {s.language for s in sets} >= {"python", "java", "javascript", "go", "csharp"}


def test_detecta_90_por_cento_do_demo_repo():
    fs = risk.apply(code.scan(DEMO))
    esperados = yaml.safe_load((FIX / "demo-esperados.yaml").read_text(encoding="utf-8"))
    total = achados = 0
    faltando = []
    for arquivo, algs in esperados.items():
        encontrados = Counter(f.algorithm for f in fs if f.location.split(":")[0] == f"demo-repo/{arquivo}")
        pedidos = Counter(a.split("@")[0] for a in algs)
        for alg, n in pedidos.items():
            total += n
            ok = min(n, encontrados[alg])
            achados += ok
            if ok < n:
                faltando.append(f"{arquivo}:{alg}")
    taxa = achados / total
    assert taxa >= 0.9, f"taxa {taxa:.0%}, faltando: {faltando}"


def test_comentario_ignorado_e_tamanho_de_chave():
    fs = code.scan(DEMO)
    py = [f for f in fs if "app.py" in f.location]
    assert not any(f.algorithm.lower() in ("sha1", "sha-1") and "comentario" in f.context for f in py)
    rsa = [f for f in py if f.algorithm == "RSA" and "generate_private_key" in f.context][0]
    assert rsa.key_size == 1024
    java_rsa = [f for f in fs if "Cripto.java" in f.location and "KeyPairGenerator" in f.context][0]
    assert java_rsa.key_size == 2048


def test_assinatura_composta_vira_dois_achados():
    fs = risk.apply(code.scan(DEMO))
    linha = [f for f in fs if "SHA1withRSA" in f.context]
    assert {f.algorithm for f in linha} == {"RSA", "SHA-1"}
    assert any(f.algorithm == "SHA-1" and f.risk == "CRITICO" for f in linha)


def test_mlkem_ok():
    fs = risk.apply(code.scan(DEMO))
    assert any(f.algorithm == "ML-KEM" and f.risk == "OK" for f in fs)


def test_scan_text_regra_nova(tmp_path):
    (tmp_path / "x.yaml").write_text(
        "language: cobol\nextensions: ['.cob']\nrules:\n"
        "  - {id: CB1, pattern: 'CALL \"RSA\"', algorithm: RSA, primitive: pke}\n", encoding="utf-8")
    sets = code.load_rules(extra_dir=tmp_path)
    fs = code.scan_text('       CALL "RSA" USING K.', "a.cob", sets, ".cob")
    assert fs and fs[0].algorithm == "RSA"


def test_is_git_url():
    assert code.is_git_url("https://github.com/org/repo.git")
    assert code.is_git_url("git@github.com:org/repo.git")
    assert not code.is_git_url("./pasta")
