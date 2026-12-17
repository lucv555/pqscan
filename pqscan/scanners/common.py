"""Utilidades comuns aos scanners de disco."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterator

IGNORAR_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__",
    ".tox", ".mypy_cache", ".pytest_cache", "dist", "build", "target", "bin", "obj",
    ".idea", ".vscode", "vendor", ".gradle", "site-packages", "dist-packages", "__pypackages__",
    ".nox", "bower_components", "Pods", ".terraform", ".next", ".nuxt", "coverage", "htmlcov",
}
# .venv-linux, venv311, .env-dev etc.
IGNORAR_PADRAO = re.compile(r"^\.?(venv|virtualenv|env)([-_.].*|\d+)?$", re.I)


def ignorar_dir(dirpath: str, nome: str) -> bool:
    if nome in IGNORAR_DIRS or IGNORAR_PADRAO.match(nome):
        return True
    return os.path.isfile(os.path.join(dirpath, nome, "pyvenv.cfg"))  # qualquer virtualenv do Python
MAX_BYTES = 2 * 1024 * 1024


def walk(root: Path) -> Iterator[Path]:
    """Percorre arquivos ignorando pastas de dependências e arquivos grandes."""
    root = Path(root)
    if root.is_file():
        yield root
        return
    raiz = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not ignorar_dir(dirpath, d)]
        for name in filenames:
            p = Path(dirpath) / name
            try:
                # link simbólico para fora da pasta (ex.: ~/.ssh/id_rsa num repositório malicioso) é ignorado
                if p.is_symlink() and not p.resolve().is_relative_to(raiz):
                    continue
                if p.is_file() and p.stat().st_size <= MAX_BYTES:
                    yield p
            except OSError:
                continue


def rel(path: Path, root: Path) -> str:
    """Caminho exibido: nome-da-pasta-raiz/relativo (com barras normais)."""
    root = Path(root)
    base = root.name if root.is_dir() else root.parent.name
    try:
        r = path.relative_to(root if root.is_dir() else root.parent)
    except ValueError:
        r = path
    return f"{base}/{r.as_posix()}" if base else r.as_posix()


def read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None  # binário
    return data.decode("utf-8", errors="replace")
