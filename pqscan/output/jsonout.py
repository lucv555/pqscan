"""achados.json: resultado legível por máquina (usado também como base do modo diff)."""
from __future__ import annotations

import json
from pathlib import Path

from .. import __version__


def build(res) -> dict:
    return {
        "ferramenta": "pqscan", "versao": __version__, "gerado_em": res.data.isoformat(),
        "organizacao": res.organizacao, "nota": res.nota, "contagem": res.contagem, "motor": res.motor,
        "achados": [f.to_dict() for f in res.findings],
    }


def write(res, path: str | Path) -> Path:
    path = Path(path)
    path.write_text(json.dumps(build(res), ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def load_impressoes(path: str | Path) -> set[str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {a.get("extra", {}).get("impressao") for a in data.get("achados", [])} - {None}
