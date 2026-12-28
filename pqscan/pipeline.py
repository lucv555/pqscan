"""Orquestra as varreduras e reúne o resultado."""
from __future__ import annotations

from pathlib import Path

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from . import ignore, privacidade, risk
from .config import Config
from .model import Finding, Host
from .scanners import code as code_scanner
from .scanners import configs as configs_scanner
from .scanners import dependencies as deps_scanner
from .scanners import files as files_scanner
from .scanners import tls as tls_scanner

Progress = Callable[[str], None]


@dataclass
class ScanResult:
    organizacao: str = "Organização"
    data: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    repos: list[str] = field(default_factory=list)
    hosts: list[tls_scanner.HostResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    erros: list[str] = field(default_factory=list)
    repos_com_erro: int = 0
    motor: str = "regex"
    ignorados: int = 0

    @property
    def n_ativos(self) -> int:
        return max(1, len(self.repos) + len(self.hosts))

    @property
    def nota(self) -> int:
        return risk.readiness_score(self.findings, self.n_ativos)

    @property
    def contagem(self) -> dict[str, int]:
        return risk.count_by_risk(self.findings)


def scan_code_target(alvo: str, progress: Progress | None = None, motor: str = "auto",
                     usar_ignore: bool = True, ignore_arquivo: Path | None = None) -> tuple[list[Finding], int]:
    """Código, dependências, chaves/certificados e configs de uma pasta ou URL Git.

    Retorna (achados, quantidade suprimida pelo .pqscanignore). Com ignore_arquivo, usa só esse
    arquivo de regras e desliga os comentários `pqscan:ignorar` do código varrido: é o modo de CI,
    em que quem abre o pull request não pode esconder os próprios achados.
    """
    with code_scanner.Target(alvo) as path:
        if progress:
            progress(f"Varredura de {privacidade.alvo(alvo)}")
        fs = (code_scanner.scan(path, motor=motor) + deps_scanner.scan(path)
              + files_scanner.scan(path) + configs_scanner.scan(path))
        n = 0
        if usar_ignore and ignore_arquivo is not None:
            fs, n = ignore.apply(fs, ignore.load_file(ignore_arquivo), path.name, inline=False)
        elif usar_ignore:
            fs, n = ignore.apply(fs, ignore.load(path), path.name)
        # por último: as regras de ignorar precisam da linha original (comentário pqscan:ignorar)
        for f in fs:
            f.impressao_antiga = impressao(f)
            privacidade.limpar(f)
        return fs, n


def run(cfg: Config, repos: list[str] | None = None, hosts: list[Host] | None = None,
        timeout: float = 5.0, progress: Progress | None = None, motor: str = "auto",
        usar_ignore: bool = True, ignore_arquivo: Path | None = None) -> ScanResult:
    repos = cfg.repos if repos is None else repos
    hosts = cfg.hosts if hosts is None else hosts
    res = ScanResult(organizacao=cfg.organizacao, repos=[privacidade.alvo(r) for r in repos])
    if repos:
        res.motor = code_scanner.motor_efetivo(motor)
    for alvo in repos:
        try:
            fs, n = scan_code_target(alvo, progress, motor=res.motor, usar_ignore=usar_ignore,
                                     ignore_arquivo=ignore_arquivo)
            res.findings += fs
            res.ignorados += n
        except Exception as exc:  # noqa: BLE001 - um repositório com erro não derruba os outros
            res.erros.append(privacidade.erro(alvo, exc))
            res.repos_com_erro += 1
    if hosts:
        if progress:
            progress(f"Varredura TLS de {len(hosts)} host(s)")
        res.hosts = tls_scanner.scan(hosts, timeout=timeout)
        for h in res.hosts:
            for f in h.findings:
                privacidade.limpar(f)
            res.findings += h.findings
            if not h.ok:
                res.erros.append(f"{h.location}: {h.erro}")
    risk.apply(res.findings, cfg)
    for f in res.findings:
        f.extra["impressao"] = impressao(f)
    return res


def impressao(f: Finding) -> str:
    """Identidade do achado que não muda com a linha nem com o nome da pasta raiz (usada no modo diff)."""
    import hashlib
    import re as _re

    loc = f.location
    if f.source != "tls":
        loc = _re.sub(r":\d+$", "", loc).split("/", 1)[-1]
    ctx = " ".join(f.context.split()) if f.source in ("code", "config") else ""
    raw = f"{f.source}|{loc}|{f.algorithm}|{f.primitive}|{f.key_size}|{ctx}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def compare(res: ScanResult, anterior: list[str] | set[str]) -> int:
    """Deixa só os achados novos (impressão ausente na varredura anterior). Retorna quantos já existiam."""
    antes = set(anterior)
    novos = [f for f in res.findings
             if not antes & {f.extra.get("impressao"), f.impressao_antiga}]
    existentes = len(res.findings) - len(novos)
    res.findings = novos
    return existentes
