"""Resumo em Markdown para comentário de pull/merge request."""
from __future__ import annotations

from pathlib import Path

from ..labels import ORIGEM, RISCO
from ..risk import RISK_ORDER

MARCA = "<!-- pqscan-resumo -->"


def _celula(texto: str) -> str:
    """Texto vindo do código varrido (nomes de arquivo, trechos) não pode quebrar a tabela nem virar
    link, menção (@usuario) ou HTML no comentário do pull request."""
    t = " ".join(str(texto).split()).replace("`", "'").replace("|", "/")
    return t.replace("<", "&lt;").replace(">", "&gt;").replace("@", "@\u200b")[:200]


EMOJI = {"CRITICO": "🔴", "ALTO": "🟠", "MEDIO": "🟡", "BAIXO": "⚪", "OK": "🟢"}


def render(res, modo_diff: bool = False, falhou: bool = False, limite: str | None = None, maximo: int = 15) -> str:
    c = res.contagem
    titulo = "achados novos neste PR" if modo_diff else "achados"
    linhas = [MARCA, "## pqscan: criptografia e prontidão pós-quântica", ""]
    if falhou and limite:
        linhas.append(f"❌ **Bloqueado**: há {titulo} com risco {RISCO[limite].lower()} ou maior.")
    elif modo_diff and not res.findings:
        linhas.append("✅ Nenhum uso novo de criptografia vulnerável.")
    else:
        linhas.append(f"✅ Nenhum achado com risco {RISCO[limite].lower()} ou maior." if limite else "")
    linhas += ["", f"**{sum(c.values())} {titulo}**: " + " · ".join(f"{EMOJI[k]} {RISCO[k]} {c[k]}" for k in c if c[k]), ""]
    acao = sorted([f for f in res.findings if f.risk != "OK"], key=lambda f: (-RISK_ORDER[f.risk], -f.priority, f.location))
    if acao:
        linhas += ["| Risco | Algoritmo | Local | O que fazer |", "|---|---|---|---|"]
        for f in acao[:maximo]:
            alg = _celula(f"{f.algorithm} {f.key_size}" if f.key_size else f.algorithm)
            rec = _celula(f.recommendation.split(". ")[0])
            linhas.append(f"| {EMOJI[f.risk]} {RISCO[f.risk]} | {alg} | `{_celula(f.location)}` ({ORIGEM[f.source]}) | {rec} |")
        if len(acao) > maximo:
            linhas.append(f"\n… e mais {len(acao) - maximo}. Veja o relatório completo nos artefatos da execução.")
    if res.ignorados:
        linhas += ["", f"⚠️ {res.ignorados} achado(s) suprimido(s) por regras de ignorar. Confira se a supressão é legítima."]
    if not modo_diff:
        linhas += ["", f"Nota de prontidão pós-quântica: **{res.nota}/100**."]
    linhas += ["", "<sub>Falso positivo? Adicione o id ao `.pqscanignore` com `pqscan ignorar <id>`.</sub>"]
    return "\n".join(linhas) + "\n"


def write(res, path: str | Path, **kw) -> Path:
    path = Path(path)
    path.write_text(render(res, **kw), encoding="utf-8")
    return path
