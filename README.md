# pqscan

Português | [English](README.en.md)

[![testes](https://github.com/lucv555/pqscan/actions/workflows/testes.yml/badge.svg)](https://github.com/lucv555/pqscan/actions/workflows/testes.yml)
![licença](https://img.shields.io/badge/licen%C3%A7a-Apache--2.0-blue)
![python](https://img.shields.io/badge/python-3.12%2B-blue)

O pqscan mostra onde um sistema usa criptografia que o computador quântico vai quebrar, ou que já está quebrada hoje, e diz o que trocar primeiro. Ele lê código, dependências, certificados, chaves, arquivos de configuração e servidores TLS. No fim, entrega uma nota de 0 a 100, um relatório para a diretoria e um inventário no padrão CycloneDX (CBOM).

Também assina documentos com assinatura pós-quântica, para contratos e laudos que precisam continuar válidos por décadas.

É gratuito, roda na sua máquina e não envia nada para fora ([privacidade](PRIVACY.md)).

Vídeo de 1 minuto: [em português](docs/video/demonstracao.mp4) · [in English](docs/video/demo-en.mp4). Para usar numa organização, siga o [guia corporativo](docs/guia-corporativo.md).

![Saída do pqscan no terminal](docs/img/terminal.png)

## Por que agora

Em 2024 o NIST publicou os primeiros padrões de criptografia pós-quântica: ML-KEM (FIPS 203), ML-DSA (FIPS 204) e SLH-DSA (FIPS 205). No mesmo pacote, marcou RSA e curvas elípticas como obsoletos em 2030 e proibidos em 2035 (NIST IR 8547).

O risco já existe antes disso. Quem copia hoje um tráfego cifrado com RSA pode guardá-lo e decifrá-lo quando houver um computador quântico capaz. Por isso dados que precisam ficar sigilosos por muitos anos, como prontuários, processos e dados bancários, já estão expostos.

Trocar criptografia leva anos em uma organização grande, e o primeiro passo é saber onde ela está. É isso que o pqscan faz.

## Instalação

Precisa do Python 3.12 ou mais novo e do [pipx](https://pipx.pypa.io).

```bash
git clone https://github.com/lucv555/pqscan.git
cd pqscan
pipx install ".[semgrep]"
```

O `[semgrep]` instala junto o [Semgrep](https://semgrep.dev), que entende a estrutura do código e evita alarmes falsos. Se ele não instalar na sua máquina, use `pipx install .`. O pqscan funciona do mesmo jeito, só com uma análise por texto um pouco menos precisa (os números estão em [Precisão](#precisão)).

No Windows, se ainda não tiver o pipx, rode `py -m pip install --user pipx` e depois `py -m pipx ensurepath`. Feche e abra o terminal antes de continuar.

## Primeiro uso

O repositório traz um sistema de demonstração cheio de criptografia ruim de propósito:

```bash
pqscan code tests/fixtures/demo-repo
```

Em poucos segundos, a pasta `saida/` recebe cinco arquivos:

| Arquivo | Para quem | O que tem |
|---|---|---|
| `executivo.html` | Diretoria | Duas páginas: nota, gráficos, os 10 maiores riscos, prazos e o que decidir agora |
| `relatorio.html` | Equipe técnica | Todos os achados com filtro, prioridade, recomendação e roteiro de migração |
| `cbom.json` | Ferramentas | Inventário no padrão CycloneDX 1.6, validado contra o schema oficial |
| `achados.csv` | Planilha | Os achados para abrir no Excel (separador `;`) |
| `achados.json` | Integrações | Os mesmos achados, usados também pelo modo de comparação |

Os HTML abrem sem internet e viram PDF pelo "Imprimir" do navegador. Há um exemplo de cada em [`docs/exemplo`](docs/exemplo).

Senhas escritas no código não vão para os relatórios. O trecho mostrado guarda só o que é criptografia:

| No código | No relatório |
|---|---|
| `hashlib.md5("SENHA-FICTICIA-123".encode())` | `hashlib.md5("***".encode())` |

### Relatório executivo

![Relatório executivo](docs/img/executivo.png)

### Relatório técnico

![Relatório técnico](docs/img/relatorio.png)

A lista de achados, com filtro por texto, risco e origem:

![Lista de achados](docs/img/achados.png)

## Comandos

```bash
pqscan code ./meu-sistema                     # código, dependências, certificados, chaves e configurações
pqscan code https://github.com/org/repo.git   # clona e analisa (precisa do git instalado)
pqscan tls servidores.txt --autorizado        # servidores TLS, um host[:porta] por linha
pqscan init                                   # cria um pqscan.yaml de exemplo
pqscan diagnostico                            # mostra as versões instaladas, para pedir ajuda
pqscan all --config pqscan.yaml --autorizado  # tudo o que está no pqscan.yaml
```

Se nenhum alvo abrir, o comando termina com código 1, para um caminho errado não parecer aprovação. Os demais códigos estão na [arquitetura](docs/arquitetura.md#contratos).

Para levar as bibliotecas ao Dependency-Track 4.x, que recusa CBOM, use `--bibliotecas-cdx arquivo.json` ([testes com outras ferramentas](docs/interoperabilidade.md)).

Use `--out` para mudar a pasta de saída. O motor de análise de código é escolhido sozinho: Semgrep quando instalado, texto quando não. Dá para forçar com `--motor semgrep` ou `--motor regex`.

### pqscan.yaml

O arquivo de configuração diz o que analisar e quanto cada sistema importa:

```yaml
organizacao: "Prefeitura Exemplo"
repos: ["./sistema-a", "https://github.com/org/sistema-b.git"]
hosts: ["portal.exemplo.gov.br:443"]
ativos:
  - match: "sistema-a"        # trecho do caminho ou do nome do servidor
    exposicao: internet       # internet | interno
    sensibilidade: saude      # pessoal | saude | financeiro | sigiloso
    vida_util_anos: 20        # por quantos anos o dado precisa ficar sigiloso
anos_ate_quantico: 10
anos_para_migrar: 5
```

Sistema exposto à internet ou com dado sensível sobe na fila. Também sobe o dado que precisa ficar sigiloso por mais tempo do que falta para o computador quântico chegar, somado ao tempo de migração (a chamada desigualdade de Mosca).

## O que é analisado

| Onde | O que o pqscan procura |
|---|---|
| Código | Python, Java/Kotlin, JavaScript/TypeScript, Go e C#. As regras ficam em arquivos YAML ([`pqscan/rules`](pqscan/rules)): para incluir uma regra nova não é preciso programar |
| Dependências | `requirements*.txt`, `pyproject.toml`, `package.json`, `pom.xml`, `build.gradle`, `go.mod` e `.csproj`. Aponta bibliotecas abandonadas (pycrypto, crypto-js, jwt-go) e versões sem suporte a ML-KEM e ML-DSA (cryptography antes da 47, Bouncy Castle antes da 1.79, Go antes da 1.24) |
| Arquivos | Certificados e chaves (`.pem .crt .cer .der .key .p12 .pfx .jks .pub`, `id_rsa*`). O conteúdo de chave privada nunca vai para o relatório |
| Configurações | nginx, Apache, OpenSSH, `openssl.cnf`, YAML, `.env` e `.properties` |
| Servidores | Versão do TLS, cifra, troca de chaves, certificado, versões antigas ainda aceitas e suporte ao grupo pós-quântico `X25519MLKEM768` |

Ambientes virtuais (`.venv`, `venv*`, `node_modules`, `site-packages`) ficam de fora: o que conta é o código do sistema, não o das bibliotecas.

### Como o risco é classificado

| Risco | Exemplos | Por quê |
|---|---|---|
| Crítico | MD5 e SHA-1 em segurança, DES, 3DES, RC4, RSA com menos de 2048 bits, TLS 1.1 ou anterior | Já dá para quebrar hoje |
| Alto | RSA, DSA, Diffie-Hellman, ECDH, ECDSA, Ed25519, X25519 | O computador quântico quebra |
| Médio | AES-128 (inclui Fernet), HMAC-MD5, TLS 1.2 | Ainda seguro, mas com margem menor |
| Baixo | SHA-256, AES sem tamanho conhecido, PBKDF2, MD5 usado como identificador ou chave de cache | Adequado hoje ou não protege segredo. Entra no inventário e não baixa a nota |
| OK | AES-256, SHA-384/512, SHA-3, ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768 | Resiste ao computador quântico |

A nota é `100 − (críticos × 10 + altos × 4 + médios × 1) ÷ número de sistemas`, com mínimo zero.

## Teste em sites reais

Em 16/12/2026 o pqscan analisou cinco sites públicos, fazendo só o mesmo aperto de mão TLS que um navegador faz:

| Site | Aceita o grupo pós-quântico X25519MLKEM768 |
|---|---|
| google.com | Sim |
| cloudflare.com | Sim |
| bb.com.br | Sim |
| github.com | Não |
| gov.br | Não |

Para verificar esse grupo, o pqscan usa o `openssl s_client` do OpenSSL 3.5 ou mais novo. Sem ele, essa coluna aparece como "não verificado" e o resto da análise funciona normalmente. A imagem Docker já vem com o OpenSSL certo:

```bash
docker build -t pqscan .
docker run --rm -v "${PWD}:/dados" pqscan all --config pqscan.yaml --autorizado
```

## Selo pós-quântico de documentos

Contratos, laudos, prontuários e escrituras precisam provar autenticidade por décadas, e uma assinatura RSA feita hoje pode ser forjada quando o computador quântico chegar. O selo do pqscan assina com duas assinaturas ao mesmo tempo: ML-DSA-65 (NIST FIPS 204), que resiste ao computador quântico, e Ed25519, que é a clássica. As duas precisam conferir.

```bash
pqscan selo chave --nome "Maria Souza" --organizacao "Cartório Exemplo" --saida maria
pqscan selo assinar contrato.pdf --chave maria.privada.pem --motivo "Contrato 12/2026"
pqscan selo verificar contrato.pdf --confiar maria.publica.json
pqscan selo pagina verificador.html
```

1. `chave` cria `maria.privada.pem`, protegida por senha, que fica só com quem assina, e `maria.publica.json`, que pode ser divulgada.
2. `assinar` gera `contrato.pdf.selo.json` ao lado do documento. O PDF não muda, então o selo funciona com qualquer tipo de arquivo.
3. `verificar` confere o documento e as duas assinaturas. Sai com código 4 se algo não bater.
4. `pagina` gera um HTML que qualquer pessoa abre no navegador para conferir um selo, sem instalar nada e sem internet.

| Documento original | Documento alterado depois do selo |
|---|---|
| ![Selo válido](docs/img/selo-valido.png) | ![Selo inválido](docs/img/selo-alterado.png) |

O selo não substitui a assinatura ICP-Brasil onde a lei exige, e a data registrada é a do relógio de quem assina. Ele serve como uma camada a mais de integridade e autoria para guarda longa.

## Integração contínua

Num pull request, o pqscan analisa a branch de destino e a do PR e mostra só o que é novo. Mudar uma linha de lugar não conta como achado novo.

```bash
pqscan code . --out base   # na branch principal
pqscan code . --comparar-com base/achados.json --falhar-em CRITICO --resumo-md resumo.md
```

`--falhar-em` (CRITICO, ALTO ou MEDIO) faz o comando terminar com código 3 quando aparece um achado novo daquele nível ou acima, o que reprova a pipeline. `--resumo-md` gera o texto do comentário do PR.

### GitHub Actions

Este repositório também é uma Action. Crie `.github/workflows/pqscan.yml` no seu projeto:

```yaml
name: pqscan
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  pull-requests: write
jobs:
  pqscan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: lucv555/pqscan@v0.8.0
        with:
          falhar-em: CRITICO
```

A Action comenta no PR (sempre no mesmo comentário), guarda os relatórios como artefato da execução e reprova o PR quando entra criptografia vulnerável nova. As regras de supressão usadas são as da branch de destino, para que um PR não consiga esconder os próprios achados.

Há modelos prontos para [GitLab CI](ci/pqscan.gitlab-ci.yml) e [Azure DevOps](ci/azure-pipelines.yml).

## Falsos positivos

Crie um arquivo `.pqscanignore` na raiz do projeto analisado:

```text
tests/**              # ignora uma pasta inteira
regra:PY007           # ignora uma regra
alg:MD5@scripts/*     # ignora um algoritmo em certos arquivos
id:3fa2b1c9d0e1       # ignora um achado específico
```

O id de cada achado está na coluna `id` do `achados.csv`. Para incluir pelo terminal:

```bash
pqscan ignorar 3fa2b1c9d0e1 --pasta ./meu-sistema --motivo "MD5 só para nome de arquivo de cache"
```

Também dá para marcar a própria linha com o comentário `pqscan:ignorar`. Linhas com `# nosec` (bandit, gosec) caem de nível. Para ver tudo, inclusive o que foi suprimido, use `--sem-ignore`.

## Precisão

O arquivo [`tests/benchmark/casos.yaml`](tests/benchmark/casos.yaml) tem 100 casos nas 5 linguagens. Alguns são usos reais de criptografia. Outros são armadilhas, como o nome de um algoritmo dentro de um texto, de um comentário ou de uma chamada quebrada em várias linhas.

| Motor | Encontrou o que devia | Não inventou achado |
|---|---|---|
| Semgrep + texto | 100% (89 de 89) | 100% (nenhum alarme falso) |
| Só texto | 96,6% (86 de 89) | 90,5% (9 alarmes falsos) |

Para rodar: `python tests/benchmark/benchmark.py --motor semgrep` (ou `--motor regex`). Os casos foram escritos junto com as regras, e código do mundo real é mais variado. Trate os números como teste de regressão, não como garantia. Casos novos são bem-vindos.

Há também uma [comparação com outras 13 ferramentas](docs/comparativo.md) num conjunto independente. Nela o pqscan 0.5.0 achou toda a criptografia vulnerável dos exemplos, mas deixou passar AES, HMAC, PBKDF2 e hashes em Python e Go. A 0.7.0 corrige isso. Em 24 projetos reais, escolhidos antes de escrever as regras, ela encontrou 152 de 158 usos de hashes, HMAC e AES, contra 49 da versão anterior. A 0.8.0 faz o mesmo com SHA-2 e AES em C#: em outros 60 projetos, escolhidos do mesmo jeito, encontrou 365 de 366 chamadas diretas, contra 3 antes. A 0.9.0 cuida das assinaturas RSA e de curvas elípticas em C#, que um computador quântico quebraria: em mais 60 projetos, encontrou 128 de 137, contra 58 antes.

![Barras comparando quantos usos de criptografia o pqscan encontra antes e depois das versões 0.7.0, 0.8.0 e 0.9.0](docs/img/cobertura.png)

## Limitações

- A análise de código não segue o caminho dos dados. Um algoritmo escolhido em tempo de execução, lido de uma variável, passa despercebido.
- Binários, HSM, KMS de nuvem e servidores SSH remotos ainda não são analisados.
- O selo não tem carimbo de tempo de terceiros.
- O inventário não é completo. Em Java, JavaScript e C#, a 0.7.0 encontrou 70 de 80 usos de HMAC e PBKDF2 em projetos reais. Em C#, um SHA-256 passado como opção para outra função, como `HKDF` ou `rsa.SignData`, não aparece ([comparativo](docs/comparativo.md)).
- A versão de cada biblioteca é a escrita no manifesto, que pode não ser a instalada.
- Não é auditoria, teste de invasão nem certificação. O resultado precisa da revisão de quem conhece o sistema.

## Uso responsável

Analise só sistemas seus, públicos ou com autorização por escrito do dono. Por isso a análise de servidores exige a opção `--autorizado`. Detalhes de segurança e como avisar sobre uma falha estão em [SECURITY.md](SECURITY.md).

## Suporte e desenvolvimento

O projeto é mantido por uma pessoa, sem prazo garantido. Os canais e a política de versões estão em [SUPPORT.md](SUPPORT.md), e o passo a passo para contribuir em [CONTRIBUTING.md](CONTRIBUTING.md). O estado atual e o que falta estão em [PROJECT_STATUS.md](PROJECT_STATUS.md), e os testes feitos em [TEST_RESULTS.md](TEST_RESULTS.md).

O teste real do grupo pós-quântico roda quando a variável `PQSCAN_OPENSSL35` aponta para um OpenSSL 3.5 ou mais novo. A página do verificador do selo é gerada a partir de [`web/verificador`](web/verificador) com `npm ci && npm run build`. As mudanças de cada versão estão no [CHANGELOG](CHANGELOG.md).

## Licença

[Apache-2.0](LICENSE). A página do verificador inclui as bibliotecas [noble](https://paulmillr.com/noble/) (MIT, [aviso](pqscan/selo/LICENCAS-TERCEIROS.txt)). O Semgrep é opcional, instalado à parte e tem licença própria (LGPL-2.1).
