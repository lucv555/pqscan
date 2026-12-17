"""Scanner TLS: versão, cifra, troca de chaves, certificado e suporte ao híbrido X25519MLKEM768.

Usa o módulo ssl da biblioteca padrão para o handshake e o certificado, e o
`openssl s_client` (OpenSSL >= 3.5) para testar o grupo pós-quântico. Sem OpenSSL 3.5,
o teste PQC fica como "nao_verificado" (não é erro).
"""
from __future__ import annotations

import re
import shutil
import socket
import ssl
import subprocess
import warnings
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography import x509

from ..algorithms import normalize
from ..model import Finding, Host
from ..suites import parse_cipher_suite
from .files import cert_findings, key_info

PQC_GROUP = "X25519MLKEM768"
GROUP_RX = re.compile(r"(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key):\s*([\w-]+)")
GROUP_MAP = {
    "X25519": "X25519", "X448": "X448", "ECDH": "ECDH", "P-256": "ECDH", "P-384": "ECDH",
    "P-521": "ECDH", "SECP256R1": "ECDH", "SECP384R1": "ECDH", "SECP521R1": "ECDH",
    "PRIME256V1": "ECDH", "DH": "DH", "FFDHE2048": "DH", "FFDHE3072": "DH",
    "X25519MLKEM768": PQC_GROUP, "SECP256R1MLKEM768": "SecP256r1MLKEM768",
    "SECP384R1MLKEM1024": "SecP384r1MLKEM1024", "MLKEM768": "ML-KEM-768", "MLKEM1024": "ML-KEM-1024",
}


@dataclass
class HostResult:
    host: str
    port: int
    ok: bool = False
    erro: str | None = None
    versao: str | None = None
    cifra: str | None = None
    grupo: str | None = None
    cert_algoritmo: str | None = None
    cert_bits: int | None = None
    cert_hash: str | None = None
    cert_assunto: str | None = None
    cert_validade: str | None = None
    cert_dias_restantes: int | None = None
    pqc: str = "nao_verificado"  # sim | nao | nao_verificado
    aceita_legado: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def location(self) -> str:
        return f"{self.host}:{self.port}"

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k != "findings"}
        d["location"] = self.location
        return d


def openssl_version(binary: str | None = None) -> tuple[int, int] | None:
    binary = binary or shutil.which("openssl")
    if not binary:
        return None
    try:
        out = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.match(r"OpenSSL\s+(\d+)\.(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else None


def openssl_supports_pqc(binary: str | None = None) -> bool:
    v = openssl_version(binary)
    return bool(v and v >= (3, 5))


def parse_group(s_client_output: str) -> str | None:
    m = GROUP_RX.search(s_client_output)
    if not m:
        return None
    raw = m.group(1).upper()
    return GROUP_MAP.get(raw, m.group(1))


def probe_pqc(host: str, port: int, timeout: float, binary: str | None = None) -> tuple[str, str | None]:
    """Retorna (pqc, grupo negociado). pqc = sim | nao | nao_verificado."""
    binary = binary or shutil.which("openssl")
    if not binary or not openssl_supports_pqc(binary):
        return "nao_verificado", None
    cmd = [binary, "s_client", "-connect", f"{host}:{port}", "-servername", host,
           "-groups", PQC_GROUP, "-tls1_3"]
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout + 2)
    except subprocess.TimeoutExpired:
        return "nao_verificado", None
    except OSError:
        return "nao_verificado", None
    out = (r.stdout or "") + (r.stderr or "")
    grupo = parse_group(out)
    if grupo == PQC_GROUP:
        return "sim", grupo
    if "handshake failure" in out or "no suitable key share" in out or "alert" in out.lower() or grupo:
        return "nao", grupo
    return "nao_verificado", grupo


def probe_group(host: str, port: int, timeout: float, binary: str | None = None) -> str | None:
    """Grupo de troca de chaves negociado com as opções padrão do openssl (qualquer versão)."""
    binary = binary or shutil.which("openssl")
    if not binary or openssl_version(binary) is None:
        return None
    cmd = [binary, "s_client", "-connect", f"{host}:{port}", "-servername", host]
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout + 2)
    except (OSError, subprocess.SubprocessError):
        return None
    return parse_group((r.stdout or "") + (r.stderr or ""))


def _context(max_version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    with warnings.catch_warnings():  # TLS 1.0/1.1 são obsoletos, mas precisamos testá-los
        warnings.simplefilter("ignore", DeprecationWarning)
        return _make_context(max_version)


def _make_context(max_version: ssl.TLSVersion | None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # inventário: queremos ver o certificado mesmo se inválido
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass
    if max_version:
        ctx.maximum_version = max_version
    return ctx


def _handshake(host: str, port: int, timeout: float, max_version: ssl.TLSVersion | None = None):
    ctx = _context(max_version)
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            return s.version(), s.cipher(), s.getpeercert(binary_form=True)


def _legacy(host: str, port: int, timeout: float) -> list[str]:
    aceitas = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        versoes = ((ssl.TLSVersion.TLSv1_1, "TLS 1.1"), (ssl.TLSVersion.TLSv1, "TLS 1.0"))
    for v, nome in versoes:
        try:
            ctx = _context(v)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = v
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as s:
                    if normalize(s.version() or "") == nome:
                        aceitas.append(nome)
        except (OSError, ssl.SSLError, ValueError):
            continue
    return aceitas


def scan_host(h: Host, timeout: float = 5.0, openssl_bin: str | None = None, testar_legado: bool = True) -> HostResult:
    r = HostResult(h.host, h.port)
    loc = r.location
    try:
        versao, cifra, der = _handshake(h.host, h.port, timeout)
    except (OSError, ssl.SSLError, ValueError) as exc:
        r.erro = f"{exc.__class__.__name__}: {exc}"[:200]
        return r
    r.ok = True
    r.versao = normalize(versao or "")
    r.cifra = cifra[0] if cifra else None
    fs: list[Finding] = []
    fs.append(Finding(source="tls", location=loc, algorithm=r.versao, primitive="protocol",
                      context=f"Versão negociada {r.versao}, cifra {r.cifra}", confidence="alta",
                      asset_type="protocol", extra={"cifra": r.cifra, "versao": r.versao}))
    for alg, prim in parse_cipher_suite(r.cifra or ""):
        fs.append(Finding(source="tls", location=loc, algorithm=alg, primitive=prim,  # type: ignore[arg-type]
                          context=f"Componente da cifra {r.cifra}", confidence="alta"))

    if der:
        cert = x509.load_der_x509_certificate(der)
        cfs = cert_findings(cert, loc, source="tls")
        fs += cfs
        alg, bits, _ = key_info(cert.public_key())
        r.cert_algoritmo, r.cert_bits = alg, bits
        r.cert_assunto = cert.subject.rfc4514_string()
        na = cert.not_valid_after_utc
        r.cert_validade = na.date().isoformat()
        r.cert_dias_restantes = (na - datetime.now(timezone.utc)).days
        hs = [f.algorithm for f in cfs if f.asset_type == "algorithm"]
        r.cert_hash = normalize(hs[0]) if hs else None

    r.pqc, grupo = probe_pqc(h.host, h.port, timeout, openssl_bin)
    if r.pqc != "sim":
        grupo = probe_group(h.host, h.port, timeout, openssl_bin) or grupo
    r.grupo = grupo
    if r.pqc == "sim":
        fs.append(Finding(source="tls", location=loc, algorithm=PQC_GROUP, primitive="kem",
                          context="Servidor aceita o grupo híbrido pós-quântico X25519MLKEM768",
                          confidence="alta", extra={"pqc": "sim"}))
    elif r.versao == "TLS 1.3" or grupo:
        kex = grupo or "ECDH"
        conf = "alta" if grupo else "baixa"
        if r.pqc == "nao":
            ctx = f"Servidor NÃO aceita X25519MLKEM768; troca de chaves clássica ({kex})"
        elif grupo:
            ctx = f"Troca de chaves {kex} (suporte PQC não verificado: requer OpenSSL 3.5+)"
        else:
            ctx = "Troca de chaves clássica presumida (grupo e suporte PQC não verificados: requer OpenSSL 3.5+)"
        if not any(f.primitive == "key-agree" and f.algorithm == kex for f in fs):
            fs = [f for f in fs if not (f.primitive == "key-agree" and kex != "ECDH")]
            fs.append(Finding(source="tls", location=loc, algorithm=kex, primitive="key-agree",  # type: ignore[arg-type]
                              context=ctx, confidence=conf, extra={"pqc": r.pqc}))  # type: ignore[arg-type]

    if testar_legado:
        r.aceita_legado = _legacy(h.host, h.port, timeout)
        for nome in r.aceita_legado:
            fs.append(Finding(source="tls", location=loc, algorithm=nome, primitive="protocol",
                              context=f"Servidor ainda aceita {nome}", confidence="alta", asset_type="protocol"))
    r.findings = fs
    return r


def scan(hosts: list[Host], timeout: float = 5.0, workers: int = 10, **kw) -> list[HostResult]:
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(lambda h: scan_host(h, timeout=timeout, **kw), hosts))


def read_hosts_file(path) -> list[Host]:
    hosts = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if line:
                hosts.append(Host.parse(line))
    return hosts
