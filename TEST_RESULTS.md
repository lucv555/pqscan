# Resultados dos testes

## Versão 0.9.0, de 29/12/2026

| Conferência | Resultado |
|---|---|
| `pytest`, Linux, Python 3.13 | 160 passaram, 3 pulados |
| Benchmark de 100 casos | igual ao da 0.8.0: Semgrep 89 de 89, só texto 86 de 89 |
| 60 projetos reais em C#, RSA, ECDSA e ECDH | 128 de 137, contra 58 na 0.8.0. Depois de 2 correções feitas com base nesses projetos, 131 de 137 |
| Achados que a 0.8.0 já trazia nesses projetos | nenhum perdido |
| `ruff check .` e `mypy` | sem avisos e 0 erros |

## Versão 0.8.0, publicada em 29/12/2026

| Conferência | Resultado |
|---|---|
| `pytest`, Linux, Python 3.13 | 156 passaram, 3 pulados |
| Benchmark de 100 casos, Semgrep | 89 de 89 encontrados, nenhum alarme falso |
| Benchmark de 100 casos, só texto | 86 de 89 encontrados, 9 alarmes falsos |
| 60 projetos reais em C#, SHA-2, SHA-3 e AES | 365 de 366 chamadas diretas, contra 3 na 0.7.1. Mesmo resultado nos dois motores |
| Achados que a 0.7.1 já trazia nesses projetos | nenhum perdido |
| Instalação a partir da tag `v0.8.0`, com Semgrep, Linux, Python 3.13 | passou |
| `ruff check .` e `mypy` | sem avisos e 0 erros |

O caso 100 do benchmark mudou de gabarito: usava SHA-512 em C# e esperava nenhum achado. Agora esse hash faz parte do inventário. Por isso o total passou de 88 para 89.

## Versão 0.7.1, publicada em 28/12/2026

| Conferência | Resultado |
|---|---|
| `pytest`, Linux, Python 3.13 | 156 passaram, 3 pulados |
| Chamadas com o nome completo, 12 em Java, 10 em Kotlin e 19 em C# | todas encontradas nos dois motores |
| Arquivos dos 115 projetos reais que citam HMAC ou PBKDF2 | mesmos 110 achados de antes: nenhum perdido e nenhum novo |
| `ruff check .` e `mypy` | sem avisos e 0 erros |
| Instalação a partir da tag `v0.7.1`, com Semgrep, Linux, Python 3.13 | passou |

## Versão 0.7.0, publicada em 28/12/2026

| Conferência | Resultado |
|---|---|
| `pytest`, Linux, Python 3.13 | 150 passaram, 3 pulados |
| `ruff check .` e `mypy` | sem avisos e 0 erros |
| Benchmark de 100 casos, Semgrep | 88 de 88 encontrados, nenhum alarme falso |
| Benchmark de 100 casos, só texto | 85 de 88 encontrados, 9 alarmes falsos |
| Exemplos do BF-CBOM | Python 14 de 14, Go 14 de 14, Java 14 de 14, nenhuma isca marcada |
| 24 projetos reais, hashes, HMAC e AES | 152 de 158, contra 49 na 0.6.0 |
| 4 projetos reais, AES e PBKDF2 | 19 de 19, contra 0 na 0.6.0 |
| 115 projetos reais em Java, JavaScript e C#, HMAC e PBKDF2 | 70 de 80, contra 2 na 0.6.0 |
| Relatório da 0.6.0 usado como base, sistema de demonstração | 0 achados novos, 82 reconhecidos |
| 2.000 arquivos com Semgrep | 77 s em uma medição, antes das regras de Java, JavaScript e C# |
| Instalação a partir da tag `v0.7.0`, com Semgrep, Linux, Python 3.13 | passou |

Três dos 100 casos (25, 27 e 86) mudaram de gabarito: usavam SHA-256, SHA-384 ou BLAKE2 e esperavam nenhum achado. Agora esses hashes fazem parte do inventário. O método dos projetos reais está no [comparativo](docs/comparativo.md).

As seções abaixo são da versão 0.6.0.

Registro de 28/12/2026, versão 0.6.0, feito antes da publicação. "Executado" quer dizer que a saída foi vista nesta data. Nenhum resultado abaixo é simulado.

## Instalação limpa

Cada linha é um ambiente novo, sem o código instalado em modo de desenvolvimento. Em todas as linhas marcadas como "passou", o pacote foi instalado e analisou a demonstração. A conferência completa (`scripts/verificar_instalacao.py`), que também valida o CBOM contra o esquema oficial e procura senhas fictícias nos relatórios, rodou no Python 3.13 de desenvolvimento, no Python 3.14 a partir do pacote pronto e na base da imagem Docker.

| Ambiente | Com Semgrep | Sem Semgrep | Situação |
|---|---|---|---|
| Linux x86_64, Python 3.12.16 | passou | passou | Executado |
| Linux x86_64, Python 3.13.18 | passou | passou | Executado |
| Linux x86_64, Python 3.14.11 | passou | passou | Executado, também a partir do pacote pronto (wheel) |
| Linux x86_64, Python 3.15.3 | passou | passou | Executado |
| Base da imagem Docker (`python:3.12-slim-trixie`), usuário comum | passou | | Executado |
| Imagem Docker completa, no GitHub | passou | | Executado: montagem, `diagnostico` e análise da demonstração ([registro](https://github.com/lucv555/pqscan/actions/runs/52343250998)) |
| Windows e macOS, Python 3.12 e 3.14, no GitHub | passou | | Executado: conferência completa a partir do pacote pronto ([registro](https://github.com/lucv555/pqscan/actions/runs/52343250998)) |

## Testes automáticos

| Conferência | Antes (0.5.0) | Depois (0.6.0) |
|---|---|---|
| `pytest`, Linux, Python 3.13 | 106 passaram, 3 pulados | 135 passaram, 3 pulados |
| `pytest`, base Docker com OpenSSL 3.5.10 | não medido | 137 passaram, 1 pulado |
| `pytest`, Windows, Python 3.12 e 3.13, no GitHub | passou, total não consultado | 134 passaram, 4 pulados |
| Selo entre Python e JavaScript, com `npm ci` | não medido | 6 passaram; `npm audit` sem falhas conhecidas nas dependências da página |
| `ruff check .` | não existia | sem avisos |
| `mypy` | 13 erros | 0 erros em 33 arquivos |
| Benchmark de 100 casos, Semgrep | 100% e 100% | 100% de acerto, 100% de precisão |

Os 3 pulados em um ambiente comum pedem OpenSSL 3.5 (dois, do teste pós-quântico) e as bibliotecas JavaScript (um). Os três foram executados separadamente, como mostram as linhas acima.

## Privacidade

Na 0.5.0, um projeto inventado com 9 marcadores de senha, credencial, CPF e e-mail teve os 9 gravados nos relatórios. Na 0.6.0, um projeto com mais de 20 marcadores não tem nenhum nos seis arquivos nem no terminal, com os dois motores. O teste está em `tests/test_privacidade.py`.

Funcionamento sem rede: a análise completa rodou com a rede do sistema desligada (`unshare -rn`). Com um proxy de registro no lugar da internet, nenhuma conexão foi tentada.

## Atualizar e voltar atrás

| Passo | Resultado |
|---|---|
| Relatório da 0.5.0 usado como base na 0.6.0 | 0 achados novos, 82 reconhecidos |
| Voltar para a 0.5.0 e usar uma base da 0.6.0 | instala e roda; 3 de 82 reaparecem como novos |

## Desempenho

Nesta máquina, com 4 núcleos. Serve de comparação entre versões, não de promessa.

| Entrada | Motor | Tempo mediano | p95 | Memória máxima |
|---|---|---|---|---|
| Demonstração, 20 arquivos | texto | 0,5 s (20 vezes) | 0,6 s | não medida |
| 2.000 arquivos | texto | 2,0 s (5 vezes) | 2,1 s | 77 MB |
| 2.000 arquivos | Semgrep | 84 s (1 vez; 106 s antes do ajuste) | não medido | não medida |

## Interoperabilidade

Em [docs/interoperabilidade.md](docs/interoperabilidade.md).

## Tela dos relatórios

Medido no Chromium com 390 px e 1280 px de largura: os dois relatórios cabem na tela. Na 0.5.0, em 390 px, o conteúdo passava para 1068 px e 695 px. Não houve teste com leitor de tela.

## Falhas conhecidas

- O motor de texto dá 9 alarmes falsos nos 100 casos do benchmark.
- O Dependency-Track 4.14.8 recusa o `cbom.json`.
- A conversão para XML do CycloneDX CLI 0.33.1 gera um arquivo que não valida.

## Repetir

```bash
pip install -e ".[dev,semgrep]"
ruff check . && mypy && pytest
python scripts/verificar_instalacao.py
```
