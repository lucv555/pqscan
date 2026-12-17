"""Subcomandos `pqscan selo ...`."""
from __future__ import annotations

import os
import shutil
from importlib import resources
from pathlib import Path

import typer
from rich.console import Console

from . import core

console = Console()
selo_app = typer.Typer(help="Selo pós-quântico de documentos (assinatura ML-DSA-65 + Ed25519).", no_args_is_help=True)
ENV_SENHA = "PQSCAN_SENHA"


def _senha(nova: bool, sem_senha: bool) -> str | None:
    if sem_senha:
        return None
    if os.environ.get(ENV_SENHA):
        return os.environ[ENV_SENHA]
    return typer.prompt("Senha da chave privada", hide_input=True, confirmation_prompt=nova)


@selo_app.command("chave")
def chave(
    nome: str = typer.Option(..., "--nome", help="Nome de quem assina (pessoa ou setor)."),
    saida: Path = typer.Option(Path("minha-chave"), "--saida", help="Prefixo dos arquivos gerados."),
    organizacao: str = typer.Option("", "--organizacao"),
    sem_senha: bool = typer.Option(False, "--sem-senha", help="Grava a chave privada sem senha (não recomendado)."),
) -> None:
    """Cria um par de chaves: .privada.pem (guarde) e .publica.json (divulgue)."""
    senha = _senha(True, sem_senha)
    k = core.gerar_chave(nome, organizacao)
    try:
        priv, pub = core.salvar_chave(k, saida, senha)
    except FileExistsError as e:
        console.print(f"[red]Já existe:[/red] {e}. Não vou sobrescrever uma chave.")
        raise typer.Exit(1) from e
    console.print(f"Chave privada: {priv}  [dim](guarde em local seguro; quem tiver este arquivo assina por você)[/dim]")
    console.print(f"Chave pública: {pub}  [dim](pode divulgar)[/dim]")
    console.print(f"Impressão digital: [bold]{k.publica()['impressao_digital']}[/bold]")


@selo_app.command("assinar")
def assinar(
    documentos: list[Path] = typer.Argument(..., exists=True, dir_okay=False, help="Um ou mais arquivos."),
    chave: Path = typer.Option(..., "--chave", exists=True, help="Arquivo .privada.pem."),
    motivo: str = typer.Option("", "--motivo", help="Ex.: 'Aprovação do contrato 12/2026'."),
    sem_senha: bool = typer.Option(False, "--sem-senha", help="A chave não tem senha."),
) -> None:
    """Gera documento.selo.json ao lado de cada documento. O documento original não é alterado."""
    try:
        k = core.ler_chave_privada(chave, _senha(False, sem_senha))
    except core.SeloInvalido as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1) from e
    for d in documentos:
        console.print(f"[green]✓[/green] {d.name} → {core.assinar(d, k, motivo)}")


@selo_app.command("verificar")
def verificar(
    documento: Path = typer.Argument(..., exists=True, dir_okay=False),
    selo: Path | None = typer.Option(None, "--selo", help="Padrão: documento.selo.json."),
    confiar: Path | None = typer.Option(None, "--confiar", exists=True,
                                        help="Chave pública de referência (.publica.json) do assinante esperado."),
) -> None:
    """Confere integridade e as duas assinaturas. Sai com código 4 se o selo for inválido."""
    try:
        r = core.verificar(documento, selo, core.ler_chave_publica(confiar) if confiar else None)
    except core.SeloInvalido as e:
        console.print(f"[red]✗ {e}[/red]")
        raise typer.Exit(4) from e
    a = r.assinante
    marca = lambda ok: "[green]✓[/green]" if ok else "[red]✗[/red]"  # noqa: E731
    console.print(f"[bold {'green' if r.valido else 'red'}]{'✓ Selo válido' if r.valido else '✗ Selo inválido'}[/]")
    console.print(f"Assinante: {a.get('nome')}{' (' + a['organizacao'] + ')' if a.get('organizacao') else ''}")
    console.print(f"Assinado em: {r.assinado_em}" + (f"   Motivo: {r.motivo}" if r.motivo else ""))
    console.print(f"{marca(r.documento_confere)} " + ("Documento íntegro" if r.documento_confere else "Documento ALTERADO depois de selado"))
    console.print(f"{marca(r.ml_dsa_ok)} ML-DSA-65 (pós-quântica, NIST FIPS 204)")
    console.print(f"{marca(r.ed25519_ok)} Ed25519 (clássica)")
    if r.chave_confiavel is not None:
        console.print(f"{marca(r.chave_confiavel)} " + ("Chave de referência confere" if r.chave_confiavel else "Assinado por OUTRA chave"))
    console.print(f"Impressão digital: {a.get('impressao_digital')}")
    for p in r.problemas:
        console.print(f"[red]• {p}[/red]")
    if r.valido and r.chave_confiavel is None:
        console.print("[yellow]Confira se a impressão digital é a divulgada pelo assinante, ou use --confiar.[/yellow]")
    if not r.valido:
        raise typer.Exit(4)


@selo_app.command("pagina")
def pagina(saida: Path = typer.Argument(Path("verificador.html"))) -> None:
    """Grava a página de verificação (HTML único, funciona offline e em qualquer navegador)."""
    with resources.as_file(resources.files("pqscan.selo") / "verificador.html") as src:
        shutil.copyfile(src, saida)
    console.print(f"Página gravada em {saida}. Pode publicar no site da organização ou enviar junto com os documentos.")
