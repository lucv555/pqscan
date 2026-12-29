# pqscan

[Português](README.md) | English

pqscan finds where a system uses cryptography that a quantum computer will break, or that is already broken today, and says what to replace first. It reads source code, dependencies, certificates, keys, configuration files and TLS servers. It writes a CycloneDX 1.6 CBOM, an executive report, a technical report, CSV and JSON.

It is free, open source (Apache-2.0) and runs on your machine. No telemetry, no account. The command-line output and the reports are in Brazilian Portuguese; the [glossary](#reading-the-reports) below translates the terms you need.

Watch the [1-minute video](docs/video/demo-en.mp4).

![Technical report: list of findings](docs/img/achados.png)

## Install and run

Requires Python 3.12 or newer and [pipx](https://pipx.pypa.io).

```bash
git clone https://github.com/lucv555/pqscan.git
cd pqscan
pipx install ".[semgrep]"
pqscan code tests/fixtures/demo-repo           # source, dependencies, certificates, keys, configuration
pqscan tls servers.txt --autorizado            # TLS servers, one host[:port] per line
```

`--autorizado` confirms that you are allowed to scan those servers. Results go to `saida/`; the CBOM is `cbom.json` ([example](docs/exemplo/cbom.json)).

## What it covers

| Input | Coverage |
|---|---|
| Source code | Python, Java, Kotlin, JavaScript, TypeScript, Go and C# |
| Dependencies | pip, npm, Maven, Gradle, Go modules and NuGet manifests |
| Files | X.509 certificates, keys, nginx, Apache, OpenSSH and OpenSSL configuration |
| TLS servers | Protocol versions, cipher, certificate and support for `X25519MLKEM768` (needs OpenSSL 3.5 or newer) |

## Reading the reports

| File | For | What it has |
|---|---|---|
| `executivo.html` | Management | Two pages: score, top 10 risks, deadlines |
| `relatorio.html` | Technical team | Every finding, with filters and a migration plan |
| `cbom.json` | Tools | CycloneDX 1.6 inventory, valid against the official schema |
| `achados.csv`, `achados.json` | Spreadsheets, scripts | The same findings (`;` separator in the CSV) |

Start with the **Crítico** rows in `relatorio.html`, check each file and line with someone who knows the system, then plan the **Alto** ones.

| Term | Meaning |
|---|---|
| Crítico (critical) | Breakable today: MD5, SHA-1 signatures, DES, RC4, RSA below 2048 bits, TLS 1.1 or older |
| Alto (high) | A quantum computer will break it: RSA, ECDSA, ECDH, Ed25519, X25519 |
| Médio (medium) | Still safe, smaller margin: AES-128, HMAC-MD5, TLS 1.2 |
| Baixo, OK (low, OK) | No action needed now |
| Local, Recomendação, Confiança | File and line, what to replace it with, confidence |

The score (0 to 100) compares the same system over time. A score of 100 means that nothing was found in what the tool covers, not that the system is secure.

## Privacy

Reports keep the file, line and algorithm. String literals that are not cryptographic vocabulary become `***`, comments are dropped, and credentials in URLs, e-mail addresses and user folders are removed. File names, and personal names in some certificates, are kept. Versions up to 0.5.0 wrote whole source lines to the reports: regenerate those reports. Details are in [PRIVACY.md](PRIVACY.md) (Portuguese).

## Other tools

The CBOM was read and written back without loss by cyclonedx-python-lib 11.14.0 and validated by CycloneDX CLI 0.33.1. OWASP Dependency-Track 4.14.8 rejects CBOM components, so use `--bibliotecas-cdx libs.json` to export only the libraries. See the [test results](docs/interoperabilidade.md).

## Update, roll back, remove

```bash
git fetch --tags && git checkout v0.8.0    # or an older tag, to roll back
pipx install --force ".[semgrep]"
python scripts/verificar_instalacao.py     # ends with "Instalação aprovada." (installation approved)
pipx uninstall pqscan
```

## Exit codes

`0` finished, `1` error or incomplete scan, `2` invalid option, `3` `--falhar-em` found something at that level, `4` document seal does not match.

## Support

One maintainer, no guaranteed response time, no paid plan. Open an [issue](https://github.com/lucv555/pqscan/issues) in English or Portuguese with the output of `pqscan diagnostico`, and never attach a real report. For security problems, follow [SECURITY.md](SECURITY.md). Scan only systems you own or are authorized to test.

## GitHub Actions

```yaml
permissions:
  contents: read
  pull-requests: write
steps:
  - uses: actions/checkout@v4
  - uses: lucv555/pqscan@v0.8.0
    with:
      falhar-em: CRITICO   # fail on new findings at this level: CRITICO, ALTO or MEDIO
```

On a pull request, the action compares both branches and reports only what is new.

## How accurate it is

On the three micro projects of [BF-CBOM](https://github.com/SEG-UNIBE/BF-CBOM), an independent benchmark with known answers, pqscan 0.5.0 found 12 of 14 calls in Java, 7 of 14 in Python and 8 of 14 in Go, with no false positives. It found every quantum-vulnerable or already broken algorithm in them. It missed AES, HMAC, PBKDF2 and some hashes, so most of the other tools gave a more complete inventory.

Version 0.7.0 adds rules for those in Python and Go. On 24 real projects, picked before the rules were written, it found 152 of 158 uses of hashes, HMAC and AES, up from 49. It also adds HMAC and PBKDF2 rules for Java, JavaScript and C#: on 115 more projects, picked the same way, it found 70 of 80 uses, up from 2. Version 0.8.0 adds SHA-2, SHA-3 and AES in C#: on 60 more projects, picked the same way, it found 365 of 366 direct calls, up from 3. SHA-256 passed as an option to another function, such as `HKDF` or `rsa.SignData`, is not reported. Version 0.9.0 adds more RSA and elliptic-curve signatures in C#, including JWT login tokens: on another 60 projects, it found 128 of 137 uses, up from 58. The [full comparison](docs/comparativo.md) (in Portuguese) covers all 14 tools.

## Limitations

- No data-flow analysis: an algorithm chosen at run time from a variable is missed.
- It is not an audit or a certification: someone who knows the system must review the result.
- Binaries, HSMs, cloud KMS and remote SSH servers are not scanned.

pqscan also signs documents with ML-DSA-65 and Ed25519 together. See the [Portuguese README](README.md) for that and for every option.
