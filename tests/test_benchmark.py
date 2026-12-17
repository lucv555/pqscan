import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "benchmark"))
import benchmark  # noqa: E402

from pqscan.scanners import semgrep_engine  # noqa: E402


def test_100_casos():
    assert len(benchmark.casos()) == 100
    assert len({c["id"] for c in benchmark.casos()}) == 100


def test_benchmark_regex():
    r = benchmark.rodar("regex")
    assert r.recall >= 0.95 and r.precisao >= 0.85, r.erros


@pytest.mark.skipif(not semgrep_engine.disponivel(), reason="Semgrep não instalado")
def test_benchmark_semgrep():
    r = benchmark.rodar("semgrep")
    assert r.recall >= 0.98 and r.precisao >= 0.98, r.erros
