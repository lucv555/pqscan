# Comparação com outras ferramentas de CBOM

Há duas medições aqui. A primeira, de 24/12/2026, comparou o pqscan 0.5.0 com outras ferramentas, sem nenhum ajuste. Ela mostrou que o pqscan achava toda a criptografia vulnerável dos exemplos, mas deixava passar AES, HMAC, PBKDF2 e hashes em Python e Go, e HMAC e PBKDF2 em Java. A segunda, de 28/12/2026, mede a versão 0.7.0, que ganhou regras para isso.

![Barras comparando as versões 0.6.0 e 0.7.0: Python de 7 para 14 de 14, Go de 8 para 14 de 14, Java de 12 para 14 de 14, 24 projetos reais em Python e Go de 49 para 152 de 158, AES e PBKDF2 em 4 projetos reais de 0 para 19 de 19, HMAC e PBKDF2 em 115 projetos reais em Java, JavaScript e C# de 2 para 70 de 80](img/cobertura.png)

## Depois da melhoria (0.7.0)

| O que foi analisado | 0.6.0 | 0.7.0 |
|---|---|---|
| Exemplos do BF-CBOM em Python | 7 de 14 | 14 de 14 |
| Exemplos do BF-CBOM em Go | 8 de 14 | 14 de 14 |
| Exemplos do BF-CBOM em Java | 12 de 14 | 14 de 14 |
| 24 projetos reais em Python e Go: hashes, HMAC e AES | 49 de 158 | 152 de 158 |
| 4 projetos reais em Python e Go: AES e PBKDF2 | 0 de 19 | 19 de 19 |
| 115 projetos reais em Java, JavaScript e C#: HMAC e PBKDF2 | 2 de 80 | 70 de 80 |

**Os 14 de 14 não provam muito.** As regras novas foram escritas depois de ver o que faltou nesses mesmos exemplos. Por isso não atualizei a posição do pqscan na tabela das ferramentas. O teste que vale mais é o dos projetos reais.

### Python e Go

1. Os 24 projetos (12 em Python e 12 em Go, com menos de 20 MB) saíram da [lista de repositórios do BF-CBOM](https://github.com/SEG-UNIBE/BF-CBOM/blob/f3e6dbaf9b8e835c47cf153af93b9a69a634ede5/experiments/corpus/corpus-pc6.yaml). A ordem veio de um cálculo sobre o nome, definido antes de escrever as regras. Os nomes e as versões exatas estão em [projetos-reais.tsv](../tests/benchmark/bf_cbom/projetos-reais.tsv).
2. As regras foram gravadas (commit) antes de baixar os projetos e não mudaram depois.
3. Os 103 achados novos foram lidos um a um. Todos são usos reais.
4. Uma busca ampla por palavras como `sha256`, `hmac` e `aes` procurou o que faltou. Foram 6 casos: 5 `Fernet.generate_key()`, que só cria a chave, e 1 `hashlib.sha256` chamado por dentro de outro módulo.

Esses 24 projetos quase não usam AES e nenhum usa PBKDF2. Por isso, os outros 39 projetos da lista com o mesmo limite de tamanho foram filtrados pelos arquivos que citam AES ou PBKDF2. Quatro deles tinham as 19 chamadas da última linha da tabela, e nove dessas chamadas vêm de um projeto só.

### Java, JavaScript e C#

Aqui entram o HMAC, que prova que uma mensagem não foi alterada, e o PBKDF2, que transforma uma senha em chave. Os tokens de login JWT assinados com HS256, HS384 ou HS512 também usam HMAC.

| Linguagem | Projetos | Projetos que citam HMAC ou PBKDF2 | 0.6.0 | 0.7.0 |
|---|---|---|---|---|
| Java | 35 | 9 | 1 de 13 | 8 de 13 |
| JavaScript e TypeScript | 40 | 12 | 1 de 25 | 24 de 25 |
| C# | 40 | 21 | 0 de 42 | 38 de 42 |
| **Total** | **115** | **42** | **2 de 80** | **70 de 80** |

O cuidado foi o mesmo: projetos escolhidos antes das regras, regras gravadas antes de baixar o código e nenhum ajuste depois. Os de Java são da lista do BF-CBOM. Como ela não tem JavaScript nem C#, esses vieram de buscas no GitHub pelos temas `jwt`, `webhook` e `encryption`. São, portanto, projetos com mais chance de usar HMAC do que a média. Só os arquivos que citam esses termos foram analisados.

Os 68 achados novos foram lidos um a um. Todos são reais e nenhum baixa a nota: são de risco baixo ou OK. Dois deles são linhas que conferem se um token usa HMAC, e não o cálculo em si.

**Os 10 que faltaram:**

| Linguagem | O que não foi encontrado | Vezes |
|---|---|---|
| Java | `Keys.hmacShaKeyFor(...)`, em que a biblioteca escolhe o HMAC pelo tamanho da chave | 4 |
| Java | `SecretKeyFactory.getInstance(algoritmo)`, com o nome recebido de outra função | 1 |
| C# | `new HMACSHA256Algorithm()`, da biblioteca JWT.Net | 2 |
| C# | `IncrementalHash.CreateHMAC(...)` | 1 |
| C# | `CryptoConfig.CreateFromName(nome)`, com o nome recebido de outra função | 1 |
| JavaScript | lista de algoritmos aceitos, escolhida pela configuração | 1 |

Eles não foram corrigidos agora para o número continuar valendo: ajustar as regras a estes projetos exigiria medir em outros. Ficam fora da conta 9 trechos em C# com `Aes256CbcHmacSha512`, que é um modo de AES, e os tokens JWT criados sem dizer o algoritmo.

### O que muda no uso

Em Python e Go, dos 103 achados novos, 2 são críticos (MD5 da biblioteca pycryptodome, que antes passava) e 6 são médios. Os outros 95 são de risco baixo ou OK: entram no inventário e não baixam a nota.

### Limites

A leitura dos achados foi feita por IA (Claude), sem uma segunda conferência. O motor de texto, usado sem o Semgrep, não entende `from hashlib import sha256` e deu 1 alarme falso, em um texto de ajuda. Nele, uma chamada quebrada em várias linhas aparece como "HMAC", sem o hash. Em Java, JavaScript e C#, ele encontrou 67 dos 80, sem alarme falso.

Em C#, SHA-256 e AES (fora do modo ECB) ainda não têm regra. Em JavaScript e C#, o que foi medido é só HMAC e PBKDF2.

## Comparação com outras ferramentas (0.5.0)

Os 100 casos do [benchmark do projeto](../tests/benchmark/casos.yaml) foram escritos junto com as regras, então não servem para comparar. Aqui foram usados os microprojetos do [BF-CBOM](https://github.com/SEG-UNIBE/BF-CBOM), da Universidade de Berna, no commit `f3e6dba`. Cada um (Java, Python e Go) tem 14 chamadas criptográficas conhecidas e 8 iscas, que são trechos parecidos com criptografia, como um comentário que cita MD5.

O gabarito, o normalizador e a pontuação são os do BF-CBOM. O pqscan entrou com um [adaptador](../tests/benchmark/bf_cbom/pqscan.yaml) de leitura CycloneDX genérica.

## Resultado

Chamadas encontradas, de 14:

| Ferramenta | Java | Python | Go | Origem do número |
|---|---|---|---|---|
| CBOMkit 2.3.0 | 14 | 8 | 14 | publicado |
| CipherRadar | 14 | 14 | 13 | publicado |
| xgrep 0.101.0 | 14 | 14 | 14 | publicado e refeito aqui |
| CryptoScan 1.5.0 | 13 | 12 | 13 | publicado e refeito aqui |
| pqcheck 0.1.0 | – | 14 | 14 | publicado |
| Q-DARPAN | 14 | – | 13 | publicado |
| SCANOSS 0.43.0 | – | – | 14 | publicado |
| securin-xbom | 12 | 13 | – | publicado |
| **pqscan 0.5.0** | **12** | **7** | **8** | medido aqui |
| cdxgen 13.5.0 | 0 | – | 9 | publicado |
| CryptobomForge 1.1.0 | – | 9 | – | publicado |
| qScan 0.12.0 | 5 | 5 | 5 | publicado |
| qelens 0.1.2 | – | 5 | – | publicado |
| Cryptarium 0.3.0 | 0 | 0 | 0 | publicado |

O traço indica linguagem que a ferramenta não declara. Os números publicados vêm do [relatório do BF-CBOM](https://github.com/SEG-UNIBE/BF-CBOM/blob/f3e6dbaf9b8e835c47cf153af93b9a69a634ede5/docs/findings.md#bar-exam-bar-micro). O xgrep e o CryptoScan foram rodados de novo aqui e deram exatamente os mesmos números. As demais não foram refeitas.

Nas três linguagens, a precisão do pqscan foi 1,00 e nenhuma isca foi marcada. Os motores Semgrep e texto deram o mesmo resultado.

## O que o pqscan 0.5.0 perdeu

| Linguagem | Não encontrou |
|---|---|
| Java | HMAC-SHA256, PBKDF2 |
| Python | AES-GCM (128 e 256), AES-CBC, SHA-256 do `hashlib`, SHA3-256, HMAC-SHA256, PBKDF2 |
| Go | AES-GCM (128 e 256), AES-CBC, SHA-256, HMAC-SHA256, PBKDF2 |

Tudo o que ele perdeu é criptografia simétrica, hash ou derivação de chave. RSA, curvas elípticas, Ed25519, 3DES, SHA-1 e MD5 foram encontrados em todas as linguagens onde aparecem (8 de 8 em Java, 7 de 7 em Python, 8 de 8 em Go). Isso combina com o foco em migração, mas o AES-128 é classificado como risco médio pelo próprio pqscan e deveria aparecer.

## Limites desta comparação

- São três arquivos pequenos. Código real é mais variado, e o estudo do BF-CBOM em 162 repositórios não foi repetido com o pqscan.
- Os autores do BF-CBOM informam que os trechos e o gabarito foram escritos com ajuda de IA.
- JavaScript, C#, Kotlin, certificados, configurações e TLS não são avaliados por esses projetos.
- Tempo de execução não foi comparado: as ferramentas rodaram em máquinas diferentes.

## Como repetir

```bash
pip install -e ".[dev,semgrep]"
git clone https://github.com/SEG-UNIBE/BF-CBOM
git -C BF-CBOM checkout f3e6dbaf9b8e835c47cf153af93b9a69a634ede5
python tests/benchmark/bf_cbom/comparar.py BF-CBOM
```
