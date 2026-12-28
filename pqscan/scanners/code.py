"""Scanner de código-fonte por expressões regulares (regras em rules/*.yaml)."""
from __future__ import annotations

import re
import shutil
import tempfile
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

import yaml

from .. import privacidade
from ..algorithms import split_combined
from ..model import Finding
from . import semgrep_engine
from .common import read_text, rel, walk

KEY_SIZE_RX = [
    re.compile(r"(?:key_size|keysize|KeySize|modulusLength|bits|keyLength)\s*[=:]\s*(\d{3,5})\b"),
    re.compile(r"\.initialize\s*\(\s*(\d{3,5})\b"),
    re.compile(r"RSA\.generate\s*\(\s*(\d{3,5})\b"),
    re.compile(r"GenerateKey\s*\([^,]+,\s*(\d{3,5})\s*\)"),
    re.compile(r"(?:RSA\.Create|RSACryptoServiceProvider)\s*\(\s*(\d{3,5})\s*\)"),
    re.compile(r"[\"']rsa:(\d{3,5})[\"']"),
]
COMENTARIO = re.compile(r"^\s*(#|//|\*|/\*|--|')")
JANELA_TAMANHO = 3  # linhas após o achado onde procurar o tamanho da chave


@dataclass
class Rule:
    id: str
    language: str
    pattern: re.Pattern
    algorithm: str
    primitive: str
    confidence: str = "media"
    map: dict = field(default_factory=dict)


@dataclass
class RuleSet:
    language: str
    extensions: tuple[str, ...]
    rules: list[Rule]


def load_rules(extra_dir: Path | None = None) -> list[RuleSet]:
    """Carrega as regras embutidas (e opcionalmente as de uma pasta extra)."""
    docs: list[dict] = []
    pkg = resources.files("pqscan") / "rules"
    for entry in sorted(pkg.iterdir(), key=lambda e: e.name):
        if entry.is_file() and entry.name.endswith(".yaml"):
            d = yaml.safe_load(entry.read_text(encoding="utf-8"))
            if isinstance(d, dict) and "language" in d:  # configs.yaml e deps.yaml têm outro formato
                docs.append(d)
    if extra_dir:
        for p in sorted(Path(extra_dir).glob("*.yaml")):
            docs.append(yaml.safe_load(p.read_text(encoding="utf-8")))
    sets = []
    for d in docs:
        lang = d["language"]
        rules = [Rule(id=r["id"], language=lang, pattern=re.compile(r["pattern"]),
                      algorithm=str(r["algorithm"]), primitive=r["primitive"],
                      confidence=r.get("confidence", "media"), map=r.get("map") or {})
                 for r in d.get("rules", [])]
        sets.append(RuleSet(lang, tuple(e.lower() for e in d["extensions"]), rules))
    return sets


def _key_size(lines: list[str], idx: int) -> int | None:
    for line in lines[idx: idx + 1 + JANELA_TAMANHO]:
        for rx in KEY_SIZE_RX:
            m = rx.search(line)
            if m:
                return int(m.group(1))
    return None


def _algorithm(rule: Rule, m: re.Match) -> str:
    alg = rule.algorithm
    alg = re.sub(r"\$(\d)", lambda g: m.group(int(g.group(1))), alg)
    return str(rule.map.get(alg, alg))


GENERICOS = ("AES", "HMAC")  # nomes sem detalhe, dispensados quando a mesma linha já diz "AES-ECB" ou "HMAC-SHA256"


def _sem_genericos(findings: list[Finding]) -> list[Finding]:
    detalhes = {(f.location, g) for f in findings for g in GENERICOS if f.algorithm.upper().startswith(f"{g}-")}
    return [f for f in findings if (f.location, f.algorithm) not in detalhes]


def scan_text(text: str, location_base: str, rulesets: list[RuleSet], ext: str) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[int, str]] = set()
    lines = text.splitlines()
    active = [rs for rs in rulesets if ext in rs.extensions]
    if not active:
        return out
    for i, line in enumerate(lines):
        if COMENTARIO.match(line):
            continue
        for rs in active:
            for rule in rs.rules:
                for m in rule.pattern.finditer(line):
                    raw = _algorithm(rule, m)
                    parts = split_combined(raw)
                    for n, alg in enumerate(parts):
                        prim = rule.primitive
                        if len(parts) > 1:
                            prim = "signature"
                        if (i, alg.lower()) in seen:
                            continue
                        seen.add((i, alg.lower()))
                        size = _key_size(lines, i) if n == 0 and prim in ("pke", "signature", "key-agree") else None
                        out.append(Finding(
                            source="code", location=f"{location_base}:{i + 1}", algorithm=alg,
                            primitive=prim, key_size=size, context=line.strip()[:200],  # type: ignore[arg-type]
                            confidence=rule.confidence,  # type: ignore[arg-type]
                            extra={"regra": rule.id, "linguagem": rule.language},
                        ))
    return _sem_genericos(out)


MOTORES = ("auto", "semgrep", "regex")


class SemgrepAusente(RuntimeError):
    pass


def motor_efetivo(motor: str) -> str:
    """'auto' vira 'semgrep' se estiver instalado, senão 'regex'."""
    if motor not in MOTORES:
        raise ValueError(f"motor inválido: {motor}")
    if motor == "regex":
        return "regex"
    if semgrep_engine.disponivel():
        return "semgrep"
    if motor == "semgrep":
        raise SemgrepAusente("Semgrep não encontrado. Instale com: pipx install semgrep")
    return "regex"


def scan(root: str | Path, rulesets: list[RuleSet] | None = None, motor: str = "auto") -> list[Finding]:
    root = Path(root)
    rulesets = rulesets or load_rules()
    exts = {e for rs in rulesets for e in rs.extensions}
    arquivos: list[tuple[Path, str]] = []
    for p in walk(root):
        ext = p.suffix.lower()
        if ext not in exts:
            continue
        text = read_text(p)
        if text is not None:
            arquivos.append((p, text))

    sg = None
    if motor_efetivo(motor) == "semgrep":
        sg = semgrep_engine.run([p for p, _ in arquivos])

    por_arquivo: dict[Path, list] = {}
    for m in sg.matches if sg else ():
        por_arquivo.setdefault(m.path, []).append(m)

    findings: list[Finding] = []
    for p, text in arquivos:
        loc = rel(p, root)
        regex_fs = scan_text(text, loc, rulesets, p.suffix.lower())
        if sg is None or p.resolve() not in sg.analisados:
            for f in regex_fs:
                f.extra["motor"] = "regex"
            findings += regex_fs
            continue
        # arquivo analisado pelo Semgrep: as regras com versão Semgrep valem por ele;
        # regras só-regex continuam valendo.
        findings += [f for f in regex_fs if f.extra.get("regra") not in sg.regras]
        for f in regex_fs:
            if f.extra.get("regra") not in sg.regras:
                f.extra["motor"] = "regex"
        findings += _from_semgrep(por_arquivo.get(p.resolve(), []), text, loc)
    for f in findings:
        marcar_contexto(f)
    return findings


# Hash fraco usado só como identificador, chave de cache, checksum etc. não é falha de segurança.
NAO_CRIPTO = re.compile(
    r"usedforsecurity\s*=\s*False|\b(\w*_)?(id|ids|uid|uuid|guid|cache\w*|etag|checksum|crc|dedup\w*|"
    r"fingerprint|slug|bucket|shard|filename|file_name|nome_arquivo|cor|color|colour|seed|identificador)\b",
    re.I)
HASH_CORTADO = re.compile(r"hexdigest\(\)\s*\[\s*:?\s*\d*\s*:\s*\d+\s*\]")  # md5(...).hexdigest()[:16]
PASTA_CACHE = re.compile(r"(^|/)[^/]*cache[^/]*(/|$)", re.I)
NOSEC = re.compile(r"#\s*nosec\b|//\s*nosec\b|NOSONAR", re.I)
PASTAS_TESTE = re.compile(r"(^|/)(tests?|testing|spec|specs|__tests__|benchmarks?|bench|examples?|exemplos?|"
                          r"samples?|demo|fixtures?|mocks?)(/|$)|(^|/)test_[^/]*$|_test\.(py|go)$|\.test\.[jt]sx?$",
                          re.I)


def marcar_contexto(f: Finding) -> None:
    caminho = f.location.split("/", 1)[-1].rsplit(":", 1)[0]
    ctx = f.context or ""
    if f.algorithm in ("MD5", "SHA-1") and f.primitive == "hash" and (
            NAO_CRIPTO.search(ctx) or HASH_CORTADO.search(ctx) or PASTA_CACHE.search(caminho)):
        f.extra["uso_nao_cripto"] = True
    if NOSEC.search(ctx):  # o próprio time já revisou e marcou (bandit/gosec)
        f.extra["nosec"] = True
    if PASTAS_TESTE.search(caminho):
        f.extra["codigo_teste"] = True


def _from_semgrep(matches, text: str, loc: str) -> list[Finding]:
    lines = text.splitlines()
    by_key: dict[tuple[int, str], Finding] = {}
    for m in sorted(matches, key=lambda x: x.bits is None):  # com tamanho primeiro
        for n, alg in enumerate(split_combined(m.algorithm)):
            key = (m.line, alg.lower())
            if key in by_key:
                continue
            prim = "signature" if len(split_combined(m.algorithm)) > 1 else m.primitive
            size = m.bits if n == 0 else None
            if size is None and n == 0 and prim in ("pke", "signature", "key-agree"):
                size = _key_size(lines, m.line - 1)
            ctx = lines[m.line - 1].strip()[:200] if 0 < m.line <= len(lines) else m.text[:200]
            by_key[key] = Finding(
                source="code", location=f"{loc}:{m.line}", algorithm=alg, primitive=prim,  # type: ignore[arg-type]
                key_size=size, context=ctx, confidence="alta",
                extra={"regra": m.rule_id, "motor": "semgrep"},
            )
    return _sem_genericos(list(by_key.values()))


def is_git_url(alvo: str) -> bool:
    return bool(re.match(r"^(https://|http://|git@|ssh://)", alvo)) or alvo.endswith(".git")


class Target:
    """Pasta local ou clone temporário de um repositório Git (apagado ao sair)."""

    def __init__(self, alvo: str):
        self.alvo = alvo
        self._tmp: str | None = None
        self.path: Path

    def __enter__(self) -> Path:
        if is_git_url(self.alvo) and not Path(self.alvo).exists():
            if not re.match(r"^(https?://|git@[\w.-]+:|ssh://)", self.alvo):
                raise ValueError(f"Endereço Git não suportado (use https://, ssh:// ou git@): {self.alvo}")
            from git import Repo  # import tardio: GitPython exige git instalado

            self._tmp = tempfile.mkdtemp(prefix="pqscan-")
            limpo = privacidade.alvo(self.alvo)  # o nome da pasta aparece em todos os locais do relatório
            nome = re.sub(r"\.git$", "", limpo.rstrip("/").split("/")[-1]) or "repo"
            destino = Path(self._tmp) / nome
            # sem submódulos e sem hooks; GitPython recusa protocolos inseguros (ext::, file::) por padrão
            Repo.clone_from(self.alvo, destino, depth=1, multi_options=["--no-recurse-submodules"])
            self.path = destino
        else:
            self.path = Path(self.alvo).resolve()
            if not self.path.exists():
                raise FileNotFoundError(self.alvo)
        return self.path

    def __exit__(self, *exc) -> None:
        if self._tmp:
            shutil.rmtree(self._tmp, ignore_errors=True)
