"""Lê manifestos de dependências e aponta bibliotecas criptográficas e versões sem suporte pós-quântico."""
from __future__ import annotations

import fnmatch
import json
import re
from importlib import resources
from pathlib import Path
from urllib.parse import quote

import yaml

from ..model import Finding
from .common import read_text, rel, walk

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

PURL_TIPO = {"pypi": "pypi", "maven": "maven", "npm": "npm", "go": "golang", "nuget": "nuget"}


def _load() -> dict[str, list[dict]]:
    return yaml.safe_load((resources.files("pqscan") / "rules" / "deps.yaml").read_text(encoding="utf-8"))


BASE = _load()


def _norm(nome: str, eco: str) -> str:
    n = nome.strip().lower()
    return re.sub(r"[-_.]+", "-", n) if eco == "pypi" else n


def lookup(eco: str, nome: str) -> dict | None:
    alvo = _norm(nome, eco)
    for e in BASE.get(eco, []):
        if fnmatch.fnmatch(alvo, _norm(e["nome"], eco)):
            return e
    return None


def versao_tupla(v: str | None) -> tuple[int, ...] | None:
    if not v:
        return None
    m = re.search(r"\d+(?:\.\d+)*", v)
    return tuple(int(x) for x in m.group(0).split(".")) if m else None


def _line_of(text: str, needle: str) -> int:
    for i, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return i
    return 1


# ---------- leitores de manifesto: devolvem [(nome, versão, linha)] ----------

def parse_requirements(text: str) -> list[tuple[str, str | None, int]]:
    out: list[tuple[str, str | None, int]] = []
    for i, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)(\[[^\]]*\])?\s*(?:(==|>=|~=|<=|>|<|!=)\s*([\w.*+-]+))?", line)
        if m:
            out.append((m.group(1), m.group(4), i))
    return out


def parse_pyproject(text: str) -> list[tuple[str, str | None, int]]:
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    out = []
    deps = list(data.get("project", {}).get("dependencies", []))
    for grupo in (data.get("project", {}).get("optional-dependencies", {}) or {}).values():
        deps += grupo
    for d in deps:
        for nome, ver, _ in parse_requirements(d):
            out.append((nome, ver, _line_of(text, nome)))
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}
    for nome, spec in poetry.items():
        ver = spec if isinstance(spec, str) else (spec.get("version") if isinstance(spec, dict) else None)
        out.append((nome, ver, _line_of(text, nome)))
    return out


def parse_package_json(text: str) -> list[tuple[str, str | None, int]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    out: list[tuple[str, str | None, int]] = []
    for chave in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        for nome, ver in (data.get(chave) or {}).items():
            out.append((nome, str(ver), _line_of(text, f'"{nome}"')))
    return out


def parse_pom(text: str) -> list[tuple[str, str | None, int]]:
    bloco_props = re.search(r"<properties>(.*?)</properties>", text, re.S)
    props = dict(re.findall(r"<([\w.\-]+)>([^<${}]+)</\1>", bloco_props.group(1))) if bloco_props else {}
    out: list[tuple[str, str | None, int]] = []
    for bloco in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
        b = bloco.group(1)
        g = re.search(r"<groupId>\s*([^<]+?)\s*</groupId>", b)
        a = re.search(r"<artifactId>\s*([^<]+?)\s*</artifactId>", b)
        v = re.search(r"<version>\s*([^<]+?)\s*</version>", b)
        if not (g and a):
            continue
        ver = v.group(1) if v else None
        if ver and ver.startswith("${"):
            ver = props.get(ver[2:-1], ver)
        linha = text[: bloco.start()].count("\n") + 1 + b[: a.start()].count("\n")
        out.append((f"{g.group(1)}:{a.group(1)}", ver, linha))
    return out


def parse_gradle(text: str) -> list[tuple[str, str | None, int]]:
    out: list[tuple[str, str | None, int]] = []
    for i, line in enumerate(text.splitlines(), 1):
        for m in re.finditer(r"['\"]([\w.\-]+):([\w.\-]+):([\w.\-+]+)['\"]", line):
            out.append((f"{m.group(1)}:{m.group(2)}", m.group(3), i))
    return out


def parse_gomod(text: str) -> tuple[list[tuple[str, str | None, int]], tuple[str, int] | None]:
    out, go_ver = [], None
    em_bloco = False
    for i, line in enumerate(text.splitlines(), 1):
        s = line.split("//", 1)[0].strip()
        m = re.match(r"^go\s+(\d+\.\d+(?:\.\d+)?)", s)
        if m:
            go_ver = (m.group(1), i)
        if s.startswith("require ("):
            em_bloco = True
            continue
        if em_bloco and s == ")":
            em_bloco = False
            continue
        m = re.match(r"^(?:require\s+)?([\w.\-]+\.[\w.\-/]+)\s+(v[\w.\-+]+)", s)
        if m and (em_bloco or s.startswith("require")):
            out.append((m.group(1), m.group(2), i))
    return out, go_ver


def parse_csproj(text: str) -> tuple[list[tuple[str, str | None, int]], tuple[str, int] | None]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        for m in re.finditer(r'<PackageReference\s+Include="([^"]+)"(?:\s+Version="([^"]+)")?', line):
            out.append((m.group(1), m.group(2), i))
        for m in re.finditer(r'<package\s+id="([^"]+)"\s+version="([^"]+)"', line):
            out.append((m.group(1), m.group(2), i))
    tf = re.search(r"<TargetFrameworks?>\s*([^<]+)</TargetFrameworks?>", text)
    alvo = (tf.group(1).split(";")[0].strip(), text[: tf.start()].count("\n") + 1) if tf else None
    return out, alvo


# ---------- geração dos achados ----------

def _finding(eco: str, nome: str, ver: str | None, loc: str, entry: dict) -> Finding:
    if ver and re.search(r"[/@]", ver):  # URL Git ou caminho local: não é versão e pode ter credencial
        ver = None
    risco = entry["risco"]
    acao = entry.get("acao", "")
    nota = entry.get("nota", "")
    pqc = entry.get("pqc_desde")
    vt, pt = versao_tupla(ver), versao_tupla(pqc)
    if pqc and risco in ("BAIXO", "OK"):
        if vt is None:
            nota += f" Versão não fixada: confirme que é {pqc} ou mais nova."
        elif pt and vt < pt:
            risco = "MEDIO"
            nota += f" A versão {ver} é anterior à {pqc}, que traz os algoritmos pós-quânticos."
    purl_nome = nome.replace(":", "/") if eco == "maven" else nome
    purl = f"pkg:{PURL_TIPO[eco]}/{quote(purl_nome)}" + (f"@{quote(re.sub(r'^[^0-9v]*', '', ver))}" if ver else "")
    return Finding(
        source="dependency", location=loc, algorithm=nome, primitive="other", context=nota.strip(),
        confidence="alta" if ver else "media", risk=risco, recommendation=acao,
        quantum_vulnerable=bool(entry.get("qv")), classical_weak=risco in ("CRITICO",),
        extra={"ecossistema": eco, "versao": ver or "", "purl": purl, "pacote": nome},
    )


def _go_toolchain(ver: str, loc: str) -> Finding:
    vt = versao_tupla(ver) or (0,)
    if vt >= (1, 24):
        return Finding(source="dependency", location=loc, algorithm=f"Go {ver}", primitive="other",
                       context="Go 1.24+ tem crypto/mlkem e usa X25519MLKEM768 por padrão no TLS.",
                       confidence="alta", risk="OK", recommendation="Nenhuma.",
                       extra={"ecossistema": "go", "versao": ver, "purl": f"pkg:golang/go@{ver}", "pacote": "go"})
    return Finding(source="dependency", location=loc, algorithm=f"Go {ver}", primitive="other",
                   context="Versões do Go anteriores à 1.24 não têm crypto/mlkem nem o grupo híbrido X25519MLKEM768 no TLS.",
                   confidence="alta", risk="MEDIO", recommendation="Atualizar para Go 1.24 ou mais novo.",
                   extra={"ecossistema": "go", "versao": ver, "purl": f"pkg:golang/go@{ver}", "pacote": "go"})


def _dotnet(tf: str, loc: str) -> Finding | None:
    m = re.match(r"^net(\d+)\.\d+", tf)
    if not m:
        return None
    if int(m.group(1)) >= 10:
        return None
    return Finding(source="dependency", location=loc, algorithm=f".NET {tf}", primitive="other",
                   context="ML-KEM e ML-DSA nativos (MLKem, MLDsa) só existem a partir do .NET 10.",
                   confidence="alta", risk="BAIXO", recommendation="Planejar atualização para .NET 10+ antes da migração pós-quântica.",
                   extra={"ecossistema": "nuget", "versao": tf, "purl": f"pkg:nuget/dotnet@{tf}", "pacote": ".NET"})


def scan_file(path: Path, loc_base: str) -> list[Finding]:
    nome = path.name.lower()
    text = read_text(path)
    if text is None:
        return []
    itens: list[tuple[str, str | None, int]] = []
    extras: list[Finding] = []
    if re.match(r"^requirements.*\.(txt|in)$", nome):
        eco, itens = "pypi", parse_requirements(text)
    elif nome == "pyproject.toml":
        eco, itens = "pypi", parse_pyproject(text)
    elif nome == "package.json":
        eco, itens = "npm", parse_package_json(text)
    elif nome == "pom.xml":
        eco, itens = "maven", parse_pom(text)
    elif nome in ("build.gradle", "build.gradle.kts"):
        eco, itens = "maven", parse_gradle(text)
    elif nome == "go.mod":
        eco = "go"
        itens, gv = parse_gomod(text)
        if gv:
            extras.append(_go_toolchain(gv[0], f"{loc_base}:{gv[1]}"))
    elif nome.endswith((".csproj", ".fsproj", ".vbproj")) or nome == "packages.config":
        eco = "nuget"
        itens, tf = parse_csproj(text)
        if tf:
            f = _dotnet(tf[0], f"{loc_base}:{tf[1]}")
            if f:
                extras.append(f)
    else:
        return []
    out = extras
    for pkg, ver, linha in itens:
        entry = lookup(eco, pkg)
        if entry:
            out.append(_finding(eco, pkg, ver, f"{loc_base}:{linha}", entry))
    return out


def is_manifest(path: Path) -> bool:
    n = path.name.lower()
    return bool(re.match(r"^requirements.*\.(txt|in)$", n)) or n in (
        "pyproject.toml", "package.json", "pom.xml", "build.gradle", "build.gradle.kts", "go.mod", "packages.config",
    ) or n.endswith((".csproj", ".fsproj", ".vbproj"))


def scan(root: str | Path) -> list[Finding]:
    root = Path(root)
    out: list[Finding] = []
    for p in walk(root):
        if is_manifest(p):
            out += scan_file(p, rel(p, root))
    return out
