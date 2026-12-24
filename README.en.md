# pqscan

[Português](README.md) | English summary

pqscan finds where a system uses cryptography that a quantum computer will break, or that is already broken today, and says what to replace first. It reads source code, dependencies, certificates, keys, configuration files and TLS servers. It writes a CycloneDX 1.6 CBOM, an executive report, a technical report, CSV and JSON.

It is free, open source (Apache-2.0) and runs on your machine. The command-line output and the reports are in Brazilian Portuguese.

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

## GitHub Actions

```yaml
permissions:
  contents: read
  pull-requests: write
steps:
  - uses: actions/checkout@v4
  - uses: lucv555/pqscan@v0.5.0
    with:
      falhar-em: CRITICO   # fail on new findings at this level: CRITICO, ALTO or MEDIO
```

On a pull request, the action compares both branches and reports only what is new.

## How accurate it is

On the three micro projects of [BF-CBOM](https://github.com/SEG-UNIBE/BF-CBOM), an independent benchmark with known answers, pqscan 0.5.0 found 12 of 14 calls in Java, 7 of 14 in Python and 8 of 14 in Go, with no false positives. It found every quantum-vulnerable or already broken algorithm in them. It missed AES, HMAC, PBKDF2 and some hashes, so most of the other tools give a more complete inventory. The [full comparison](docs/comparativo.md) (in Portuguese) covers all 14 tools.

## Limitations

- No data-flow analysis: an algorithm chosen at run time from a variable is missed.
- Binaries, HSMs, cloud KMS and remote SSH servers are not scanned.

pqscan also signs documents with ML-DSA-65 and Ed25519 together. See the [Portuguese README](README.md) for that and for every option.
