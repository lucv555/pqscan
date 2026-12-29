# Comparação com outras ferramentas de CBOM

Há quatro medições aqui. A primeira, de 24/12/2026, comparou o pqscan 0.5.0 com outras ferramentas, sem nenhum ajuste. Ela mostrou que o pqscan achava toda a criptografia vulnerável dos exemplos, mas deixava passar AES, HMAC, PBKDF2 e hashes em Python e Go, e HMAC e PBKDF2 em Java. A segunda, de 28/12/2026, mede a versão 0.7.0, que ganhou regras para isso. A terceira, de 29/12/2026, mede a 0.8.0, que passou a encontrar SHA-2, SHA-3 e AES em C#. A quarta, do mesmo dia, mede a 0.9.0, com as assinaturas RSA e de curvas elípticas em C#.

![Barras de antes e depois. Da 0.8.0 para a 0.9.0: RSA e curvas elípticas em 60 projetos reais em C#, de 58 para 128 de 137. Da 0.7.1 para a 0.8.0: SHA-2 e AES em 60 projetos reais em C#, de 3 para 365 de 366. Da 0.6.0 para a 0.7.0: Python de 7 para 14 de 14, Go de 8 para 14 de 14, Java de 12 para 14 de 14, 24 projetos reais em Python e Go de 49 para 152 de 158, AES e PBKDF2 em 4 projetos reais de 0 para 19 de 19, HMAC e PBKDF2 em 115 projetos reais em Java, JavaScript e C# de 2 para 70 de 80](img/cobertura.png)

## Assinaturas RSA e de curvas elípticas em C# (0.9.0)

Quando você entra em um site, ele costuma entregar um token, que é um crachá digital. A assinatura prova que o crachá é verdadeiro. Muitas usam RSA ou curvas elípticas (ECDSA), e um computador quântico grande o bastante conseguiria falsificá-las. O pqscan já via a criação dessas chaves em C#, mas não a forma mais comum de assinar os tokens.

| 60 projetos reais em C# | 0.8.0 | 0.9.0 |
|---|---|---|
| RSA | 37 | 94 |
| ECDSA | 13 | 26 |
| ECDH, troca de chaves | 8 | 8 |
| **Total de usos encontrados, de 137** | **58** | **128** |
| Projetos com algum desses achados | 10 | 20 |

1. Os 60 projetos vieram de buscas no GitHub por temas de login e certificados, como `oauth2`, `openid-connect`, `identityserver4`, `authentication`, `saml` e `rsa`, com mais de 20 estrelas e menos de 20 MB. São, portanto, projetos com mais chance de usar assinaturas do que a média. Nenhum tinha sido usado antes.
2. A lista foi fechada antes de escrever as regras, e as regras foram gravadas (commit) antes de baixar o código. O 128 é o resultado dessas regras.
3. Só os arquivos com termos ligados ao tema foram analisados: 1.396 de 8.875, em 41 projetos.
4. Os 70 achados novos foram lidos um a um. Todos são reais. Entram na conta as linhas que conferem assinaturas ou listam os algoritmos aceitos, e não só as que assinam. São 67 de risco alto e 3 de risco médio.

**Os 9 que faltaram:**

| O que não foi encontrado | Vezes | Agora |
|---|---|---|
| `new RsaSecurityKey(...) { KeyId = ... }` e o mesmo com ECDSA, só no Semgrep | 2 | corrigido |
| Duas chamadas na mesma cadeia contadas como uma, só no Semgrep | 1 | corrigido |
| `AddSigningCredential(certificado, "RS256")` | 2 | falta |
| Lista de algoritmos aceitos escrita como texto, como `["HS256", "RS256"]` | 2 | falta |
| `RSA.Create` passado sem parênteses para outra função | 2 | falta |

As correções vieram depois de ver estes projetos. Com elas, o número neles sobe para 131 nos dois motores, mas o que vale como medida é o 128. Ficam fora da conta o algoritmo escolhido por uma variável, o certificado carregado de um arquivo, que não diz no código qual algoritmo usa, e os nomes de algoritmos do SSH. JWT.Net, jose-jwt, as assinaturas da BouncyCastle e o Ed25519 têm regra, mas quase não apareceram nos projetos: foram testados com exemplos escritos para isso.

## SHA-2, SHA-3 e AES em C# (0.8.0)

SHA-256 é uma impressão digital de um arquivo ou texto: serve para saber se algo mudou. AES é a cifra que tranca dados com uma chave. São os dois usos de criptografia mais comuns em C#, e até a 0.7.1 o pqscan só via o AES no modo ECB, que é inseguro.

| 60 projetos reais em C# | 0.7.1 | 0.8.0 |
|---|---|---|
| SHA-256 | 0 | 247 |
| AES | 0 | 78 |
| SHA-384 | 0 | 20 |
| SHA-512 | 0 | 17 |
| AES em modo ECB | 3 | 3 |
| **Total de chamadas diretas encontradas, de 366** | **3** | **365** |

1. Os 60 projetos vieram de buscas no GitHub pelos temas `cryptography`, `security`, `password-manager`, `hashing`, `backup` e `file-sharing`, com mais de 20 estrelas e menos de 20 MB. Nenhum tinha sido usado antes. A ordem veio de um cálculo sobre o nome. Os nomes e as versões exatas estão em [projetos-reais.tsv](../tests/benchmark/bf_cbom/projetos-reais.tsv).
2. A lista foi fechada antes de escrever as regras. As regras foram gravadas (commit) antes de baixar o código e não mudaram depois.
3. Dos 60 projetos, 33 citam SHA-2, SHA-3 ou AES, e 25 têm achados. Só os arquivos que citam esses termos foram analisados: 548 de 9.741.
4. Os 362 achados novos foram lidos um a um. Todos são usos reais, muitos em código de teste. Nenhum baixa a nota. Dois projetos concentram 158 dos achados.
5. Uma busca ampla por `sha256`, `aes` e parecidos procurou o que faltou. Os dois motores, Semgrep e texto, deram o mesmo resultado.

**O que conta como chamada direta:** a linha que cria ou chama o algoritmo pela biblioteca do .NET, pela BouncyCastle ou pelo Windows. O caso que faltou é um AES aberto direto no Windows, com `BCryptOpenAlgorithmProvider`.

**O que ficou fora da conta, e o pqscan não mostra como SHA-2 ou AES:**

- 68 linhas em que o SHA-2 é só uma opção de outra função, como `rsa.SignData(dados, HashAlgorithmName.SHA256, ...)` ou `HKDF.DeriveKey(HashAlgorithmName.SHA256, ...)`;
- classes de AES e SHA escritas pelo próprio projeto, sem usar uma biblioteca;
- algoritmo escolhido por uma variável.

Também apareceram 3 usos novos de HMAC-SHA256, 2 da JWT.Net e 1 de `IncrementalHash`, que a 0.7.0 não encontrava. SHA-3 não apareceu em nenhum projeto: a regra só foi testada com exemplos escritos para isso.

## Python, Go, Java e JavaScript (0.7.0)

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

Eles não foram corrigidos na 0.7.0 para o número continuar valendo: ajustar as regras a estes projetos exigiria medir em outros. Ficam fora da conta 9 trechos em C# com `Aes256CbcHmacSha512`, que é um modo de AES, e os tokens JWT criados sem dizer o algoritmo. A 0.8.0 passou a encontrar `HMACSHA256Algorithm`, `CreateHMAC` e `Aes256CbcHmacSha512`, mas o 70 de 80 continua sendo o número da 0.7.0.

### O que muda no uso

Em Python e Go, dos 103 achados novos, 2 são críticos (MD5 da biblioteca pycryptodome, que antes passava) e 6 são médios. Os outros 95 são de risco baixo ou OK: entram no inventário e não baixam a nota.

### Limites

A leitura dos achados foi feita por IA (Claude), sem uma segunda conferência. O motor de texto, usado sem o Semgrep, não entende `from hashlib import sha256` e deu 1 alarme falso, em um texto de ajuda. Nele, uma chamada quebrada em várias linhas aparece como "HMAC", sem o hash. Em Java, JavaScript e C#, ele encontrou 67 dos 80, sem alarme falso.

Em JavaScript, o que foi medido é só HMAC e PBKDF2.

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
