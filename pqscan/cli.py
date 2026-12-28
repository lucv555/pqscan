"""Interface de linha de comando do pqscan."""
from __future__ import annotations

import platform
import re
import shutil
import subprocess
import time
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import __version__, ignore
from .config import Config, write_example
from .labels import ORIGEM, PQC, RISCO
from .output import cbom, executive, jsonout, markdown, report
from .output import csv as csv_out
from .pipeline import ScanResult, compare, run
from .risk import RISK_ORDER
from .scanners import code as code_scanner
from .scanners import semgrep_engine
from .scanners import tls as tls_scanner

app = typer.Typer(
    help="pqscan: inventário criptográfico e plano de migração pós-quântica.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
    pretty_exceptions_show_locals=False,  # um erro inesperado não pode imprimir o conteúdo das variáveis
)
console = Console()

CORES = {"CRITICO": "bold red", "ALTO": "dark_orange", "MEDIO": "yellow", "BAIXO": "blue", "OK": "green"}
AVISO_AUTORIZACAO = (
    "[bold yellow]Varredura de rede exige autorização.[/bold yellow] Só varra servidores próprios, públicos "
    "ou com autorização por escrito. Confirme com a opção [bold]--autorizado[/bold]."
)

OPT_OUT = typer.Option(Path("saida"), "--out", "-o", help="Pasta onde gravar cbom.json, relatorio.html, executivo.html e achados.csv.")
OPT_CONFIG = typer.Option(None, "--config", "-c", help="Arquivo pqscan.yaml (organização, ativos, prazos).")
OPT_AUT = typer.Option(False, "--autorizado", help="Confirmo que tenho autorização para varrer estes servidores.")
OPT_TIMEOUT = typer.Option(5.0, "--timeout", help="Tempo máximo por conexão TLS, em segundos.")
OPT_MOTOR = typer.Option("auto", "--motor", help="Análise de código: auto (Semgrep se instalado), semgrep ou regex.")
OPT_SEM_IGNORE = typer.Option(False, "--sem-ignore", help="Não aplica o .pqscanignore (mostra tudo).")
OPT_IGNORE_ARQ = typer.Option(None, "--ignore-arquivo",
                              help="Usa só este arquivo de regras e ignora o .pqscanignore e os comentários "
                                   "pqscan:ignorar do código varrido (uso em CI: o PR não esconde os próprios achados).")
OPT_COMPARAR = typer.Option(None, "--comparar-com", help="achados.json de uma varredura anterior: mostra só os achados novos.")
OPT_FALHAR = typer.Option(None, "--falhar-em", help="Sai com código 3 se houver achado com este risco ou maior (CRITICO, ALTO ou MEDIO).")
OPT_RESUMO = typer.Option(None, "--resumo-md", help="Grava um resumo em Markdown (para comentário de pull request).")
OPT_BIBLIOTECAS = typer.Option(None, "--bibliotecas-cdx",
                              help="Grava também um CycloneDX só com as bibliotecas criptográficas, para ferramentas que "
                                   "não aceitam CBOM (ex.: Dependency-Track 4.x).")
NIVEIS_FALHA = ("CRITICO", "ALTO", "MEDIO")


def _version(value: bool) -> None:
    if value:
        console.print(f"pqscan {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(False, "--version", callback=_version, is_eager=True, help="Mostra a versão e sai."),
) -> None:
    pass


def _load_cfg(path: Path | None) -> Config:
    if path is None:
        path = Path("pqscan.yaml")
        if not path.exists():
            return Config()
    if not path.exists():
        console.print(f"[red]Arquivo de configuração não encontrado:[/red] {path}")
        raise typer.Exit(1)
    try:
        return Config.load(path)
    except (ValueError, TypeError, KeyError) as exc:
        console.print(f"[red]Erro em {path}:[/red] {exc}")
        raise typer.Exit(1) from exc


def _write_outputs(res: ScanResult, out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    ts = res.data.strftime("%Y-%m-%dT%H:%M:%SZ")
    return [
        cbom.write(res.findings, out / "cbom.json", res.organizacao, ts),
        report.write(res, out / "relatorio.html"),
        executive.write(res, out / "executivo.html"),
        csv_out.write(res.findings, out / "achados.csv"),
        jsonout.write(res, out / "achados.json"),
    ]


def _summary(res: ScanResult, arquivos: list[Path], segundos: float) -> None:
    n = res.nota
    cor = "red" if n < 40 else "dark_orange" if n < 60 else "yellow" if n < 80 else "green"
    c = res.contagem
    console.print()
    console.print(f"[bold]Nota de prontidão pós-quântica:[/bold] [{cor} bold]{n}/100[/]")
    console.print("  ".join(f"[{CORES[k]}]{RISCO[k]}: {c[k]}[/]" for k in c))

    if res.hosts:
        t = Table(title="Servidores TLS", title_justify="left")
        for col in ("Servidor", "Versão", "Troca de chaves", "Certificado", "Pós-quântico"):
            t.add_column(col)
        for h in res.hosts:
            if h.ok:
                cert = f"{h.cert_algoritmo or '—'} {h.cert_bits or ''}".strip()
                t.add_row(h.location, h.versao or "—", h.grupo or "não identificado", cert, PQC[h.pqc])
            else:
                t.add_row(h.location, "[red]falha[/red]", "", "", h.erro or "")
        console.print(t)

    top = report.top_prioridades(res.findings)
    if top:
        t = Table(title="As 10 prioridades", title_justify="left")
        t.add_column("Risco")
        t.add_column("Algoritmo")
        t.add_column("Local", overflow="fold")
        t.add_column("Origem")
        for f in top:
            alg = f"{f.algorithm} {f.key_size}" if f.key_size else f.algorithm
            t.add_row(f"[{CORES[f.risk]}]{RISCO[f.risk]}[/]", alg, f.location, ORIGEM[f.source])
        console.print(t)
    for e in res.erros:
        console.print(f"[yellow]Aviso:[/yellow] {e}")
    console.print(f"\n[green]Pronto em {segundos:.1f} s.[/green] Arquivos gerados:")
    for a in arquivos:
        console.print(f"  {a}")


def _execute(cfg: Config, repos: list[str], hosts, out: Path, timeout: float,
             motor: str = "auto", sem_ignore: bool = False, comparar_com: Path | None = None,
             falhar_em: str | None = None, resumo_md: Path | None = None,
             ignore_arquivo: Path | None = None, bibliotecas_cdx: Path | None = None) -> None:
    falhar_em = falhar_em or None
    if falhar_em:
        falhar_em = falhar_em.upper().replace("Í", "I").replace("É", "E")
        if falhar_em not in NIVEIS_FALHA:
            console.print(f"[red]--falhar-em deve ser um de:[/red] {', '.join(NIVEIS_FALHA)}")
            raise typer.Exit(1)
    if comparar_com and not comparar_com.exists():
        console.print(f"[red]Arquivo para comparação não encontrado:[/red] {comparar_com}")
        raise typer.Exit(1)
    inicio = time.monotonic()
    try:
        with console.status("Varrendo...") as st:
            res = run(cfg, repos=repos, hosts=hosts, timeout=timeout, progress=lambda m: st.update(m),
                      motor=motor, usar_ignore=not sem_ignore, ignore_arquivo=ignore_arquivo)
    except (code_scanner.SemgrepAusente, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    if repos:
        nome = "Semgrep + regex" if res.motor == "semgrep" else "regex (instale o Semgrep para mais precisão)"
        console.print(f"Análise de código: {nome}")
    if res.ignorados:
        console.print(f"{res.ignorados} achado(s) suprimido(s) pelo .pqscanignore")
    if comparar_com:
        existentes = compare(res, jsonout.load_impressoes(comparar_com))
        console.print(f"Modo comparação: {len(res.findings)} achado(s) novo(s); {existentes} já existiam antes.")
    try:
        arquivos = _write_outputs(res, out)
    except OSError as exc:
        console.print(f"[red]Não consegui gravar os relatórios em {out}:[/red] {exc.strerror or exc.__class__.__name__}. "
                      "Escolha outra pasta com --out ou confira a permissão de escrita.")
        raise typer.Exit(1) from exc
    falhou = falhar_em is not None and any(RISK_ORDER[f.risk] >= RISK_ORDER[falhar_em] for f in res.findings)
    if resumo_md:
        arquivos.append(markdown.write(res, resumo_md, modo_diff=bool(comparar_com), falhou=falhou, limite=falhar_em))
    if bibliotecas_cdx:
        libs = [f for f in res.findings if f.source == "dependency"]
        arquivos.append(cbom.write(libs, bibliotecas_cdx, res.organizacao, res.data.strftime("%Y-%m-%dT%H:%M:%SZ")))
    _summary(res, arquivos, time.monotonic() - inicio)
    if falhou and falhar_em:
        console.print(f"[bold red]Falhou:[/bold red] há achado(s) com risco {RISCO[falhar_em].lower()} ou maior.")
        raise typer.Exit(3)
    if res.repos_com_erro and (falhar_em or res.repos_com_erro == len(repos) and not hosts):
        console.print("[bold red]Varredura incompleta:[/bold red] veja os avisos acima. O resultado não vale como aprovação.")
        raise typer.Exit(1)


@app.command()
def init(
    path: Path = typer.Argument(Path("pqscan.yaml"), help="Arquivo a criar."),
    force: bool = typer.Option(False, "--force", help="Sobrescreve se já existir."),
) -> None:
    """Cria um pqscan.yaml de exemplo."""
    try:
        out = write_example(path, force=force)
    except FileExistsError:
        console.print(f"[red]{path} já existe.[/red] Use --force para sobrescrever.")
        raise typer.Exit(1) from None
    console.print(f"[green]Criado:[/green] {out}")


@app.command()
def code(
    alvos: list[str] = typer.Argument(..., help="Pasta(s) local(is) ou URL(s) Git."),
    out: Path = OPT_OUT,
    config: Path | None = OPT_CONFIG,
    motor: str = OPT_MOTOR,
    sem_ignore: bool = OPT_SEM_IGNORE,
    comparar_com: Path | None = OPT_COMPARAR,
    falhar_em: str | None = OPT_FALHAR,
    resumo_md: Path | None = OPT_RESUMO,
    ignore_arquivo: Path | None = OPT_IGNORE_ARQ,
    bibliotecas_cdx: Path | None = OPT_BIBLIOTECAS,
) -> None:
    """Varre código, dependências, certificados/chaves e configurações."""
    cfg = _load_cfg(config)
    _execute(cfg, list(alvos), [], out, 5.0, motor, sem_ignore, comparar_com, falhar_em, resumo_md,
             ignore_arquivo, bibliotecas_cdx)


@app.command()
def tls(
    arquivo: Path = typer.Argument(..., help="Arquivo com um host[:porta] por linha."),
    out: Path = OPT_OUT,
    config: Path | None = OPT_CONFIG,
    autorizado: bool = OPT_AUT,
    timeout: float = OPT_TIMEOUT,
) -> None:
    """Varre servidores TLS (versão, cifra, certificado e suporte pós-quântico)."""
    if not autorizado:
        console.print(AVISO_AUTORIZACAO)
        raise typer.Exit(1)
    if not arquivo.exists():
        console.print(f"[red]Arquivo não encontrado:[/red] {arquivo}")
        raise typer.Exit(1)
    cfg = _load_cfg(config)
    _aviso_openssl()
    try:
        hosts = tls_scanner.read_hosts_file(arquivo)
    except ValueError as exc:
        console.print(f"[red]{arquivo}:[/red] {exc}")
        raise typer.Exit(1) from exc
    _execute(cfg, [], hosts, out, timeout)


@app.command(name="all")
def all_(
    config: Path = typer.Option(Path("pqscan.yaml"), "--config", "-c", help="Arquivo de configuração."),
    out: Path = OPT_OUT,
    autorizado: bool = OPT_AUT,
    timeout: float = OPT_TIMEOUT,
    motor: str = OPT_MOTOR,
    sem_ignore: bool = OPT_SEM_IGNORE,
    comparar_com: Path | None = OPT_COMPARAR,
    falhar_em: str | None = OPT_FALHAR,
    resumo_md: Path | None = OPT_RESUMO,
    ignore_arquivo: Path | None = OPT_IGNORE_ARQ,
    bibliotecas_cdx: Path | None = OPT_BIBLIOTECAS,
) -> None:
    """Varre os repositórios e servidores do pqscan.yaml e gera os relatórios."""
    cfg = _load_cfg(config)
    if cfg.hosts and not autorizado:
        console.print(AVISO_AUTORIZACAO)
        raise typer.Exit(1)
    if not cfg.repos and not cfg.hosts:
        console.print("[yellow]Nada a varrer:[/yellow] preencha 'repos' e/ou 'hosts' no pqscan.yaml.")
        raise typer.Exit(1)
    if cfg.hosts:
        _aviso_openssl()
    _execute(cfg, cfg.repos, cfg.hosts, out, timeout, motor, sem_ignore, comparar_com, falhar_em, resumo_md,
             ignore_arquivo, bibliotecas_cdx)


@app.command()
def ignorar(
    achado_id: str = typer.Argument(..., help="Id do achado (coluna id do achados.csv)."),
    pasta: Path = typer.Option(Path("."), "--pasta", "-p", help="Raiz do repositório onde fica o .pqscanignore."),
    motivo: str = typer.Option("", "--motivo", "-m", help="Por que é falso positivo."),
) -> None:
    """Marca um achado como falso positivo (grava no .pqscanignore)."""
    if not re.fullmatch(r"[0-9a-f]{12}", achado_id):
        console.print("[red]Id inválido:[/red] use os 12 caracteres da coluna id do achados.csv.")
        raise typer.Exit(1)
    p = ignore.add_id(pasta, achado_id, motivo)
    console.print(f"[green]Registrado em[/green] {p}")


@app.command()
def diagnostico() -> None:
    """Mostra as versões do ambiente, para pedir ajuda. Não mostra caminhos, usuário nem dados analisados."""
    def versao(*cmd: str) -> str:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=20,
                               env=semgrep_engine.ambiente())
            m = re.search(r"\d+(\.\d+)+", r.stdout)
            return m.group(0) if m else "instalado, versão não lida"
        except (OSError, subprocess.SubprocessError):
            return "instalado, mas não executa"

    semgrep, openssl, git = semgrep_engine.executavel(), shutil.which("openssl"), shutil.which("git")
    linhas = [
        ("pqscan", __version__),
        ("Python", platform.python_version()),
        ("Sistema", f"{platform.system()} {platform.machine()}"),
        ("Semgrep", versao(semgrep, "--version") if semgrep else "ausente: a análise usa só texto"),
        ("OpenSSL", versao(openssl, "version") if openssl else "ausente"),
        ("Teste pós-quântico de TLS", "disponível" if tls_scanner.openssl_supports_pqc() else "indisponível (precisa do OpenSSL 3.5 ou mais novo)"),
        ("git", versao(git, "--version") if git else "ausente: não dá para analisar endereços Git"),
    ]
    for nome, valor in linhas:
        console.print(f"{nome}: {valor}", highlight=False)


def _aviso_openssl() -> None:
    if not tls_scanner.openssl_supports_pqc():
        console.print("[yellow]OpenSSL 3.5+ não encontrado:[/yellow] o suporte pós-quântico dos servidores "
                      "aparecerá como “não verificado”. Use a imagem Docker para o teste completo.")


from .selo.cli import selo_app  # noqa: E402

app.add_typer(selo_app, name="selo")


if __name__ == "__main__":
    app()
