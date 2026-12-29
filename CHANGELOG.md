# Mudanças

## 0.9.0
- Em C#, encontra mais assinaturas e chaves RSA e de curvas elípticas, que um computador quântico quebraria: tokens de login JWT (`SecurityAlgorithms.RsaSha256`, `EcdsaSha256`, JWT.Net, jose-jwt, IdentityServer e OpenIddict), `RSASignaturePadding`, `GetRSAPrivateKey()`, assinaturas de XML e BouncyCastle. Em 60 projetos reais, passou de 58 para 128 usos encontrados, de 137, e corrigiu 3 dos 9 que faltavam depois da medição ([comparativo](docs/comparativo.md)).
- **Mudança de comportamento:** esses achados são de risco alto (médio em código de teste) e **baixam a nota** de projetos em C# que os usam.
- Se você usa `--comparar-com` em um projeto com C#, gere a base de novo com a 0.9.0. Senão, o que passou a ser encontrado aparece como novo e bloqueia o CI com `--falhar-em ALTO`.

## 0.8.0
- Em C#, encontra SHA-256, SHA-384, SHA-512, SHA-3 e AES em qualquer modo, não só ECB. Em 60 projetos reais, passou de 3 para 365 usos encontrados, de 366 ([comparativo](docs/comparativo.md)).
- Em C#, encontra também HMAC da biblioteca JWT.Net e de `IncrementalHash`, MD5 e SHA-1 em `IncrementalHash`, `HashAlgorithm.Create("...")`, `CryptoConfig.CreateFromName("...")` e `SymmetricAlgorithm.Create("...")`, com o nome escrito no código.
- **Mudança de comportamento:** os relatórios de projetos em C# trazem mais linhas de risco baixo ou OK, que não baixam a nota. MD5, SHA-1, DES, 3DES, RC2 e AES-128 criados pelas chamadas acima baixam a nota quando aparecem.
- Se você usa `--comparar-com` em um projeto com C#, gere a base de novo com a 0.8.0. Senão, o que passou a ser encontrado aparece como novo e pode bloquear o CI com `--falhar-em`.

## 0.7.1
- **Correção:** com o Semgrep, que é o padrão, chamadas escritas com o nome completo e sem `import` não apareciam em Java, Kotlin e C#. Isso valia para todos os algoritmos, inclusive os críticos, por exemplo `javax.crypto.Cipher.getInstance("DES")` e `System.Security.Cryptography.MD5.Create()`. O motor de texto só falhava em `new System.Security.Cryptography...`. A falha existe desde a primeira versão pública.
- Exemplos de CI e de instalação apontam para a `v0.7.0`.

## 0.7.0
- Em Python e Go, encontra AES, HMAC, PBKDF2, SHA-2, SHA-3 e BLAKE2. Em Python, também Fernet e os hashes do pycryptodome, inclusive MD5 e SHA-1, que antes passavam. Em 24 projetos reais, passou de 49 para 152 usos encontrados, de 158 ([comparativo](docs/comparativo.md)).
- Em Java, JavaScript, TypeScript e C#, encontra HMAC (com SHA-1, SHA-2 e SHA-3), PBKDF2 e tokens JWT assinados com HS256, HS384 e HS512. Em 115 projetos reais, passou de 2 para 70 usos encontrados, de 80.
- **Mudança de comportamento:** os relatórios trazem mais linhas de risco baixo ou OK, que não baixam a nota. AES-ECB e MD5 do pycryptodome, AES-128, Fernet e HMAC-MD5 baixam a nota quando aparecem.
- Se você usa `--comparar-com`, gere a base de novo com a 0.7.0. Senão, o que passou a ser encontrado aparece como novo e pode bloquear o CI com `--falhar-em`.

## 0.6.0
**Atualize se você usa a 0.5.0 ou anterior.** Até ela, a linha inteira do código ia para os relatórios, com qualquer senha que estivesse na mesma linha. Apague ou gere de novo os relatórios antigos.

- Relatórios sem senhas, credenciais de URL, e-mail, CPF e pasta do usuário ([PRIVACY.md](PRIVACY.md)).
- **Mudança de comportamento:** o comando termina com código 1 quando nenhum alvo abre, ou quando algum falha com `--falhar-em` ligado. Antes terminava com 0 e nota 100.
- Relatórios do próprio pqscan e inventários CycloneDX dentro da pasta analisada não contam mais como achados. Isso quebrava o `--comparar-com`.
- Um `pom.xml` malformado não interrompe mais a análise do repositório.
- Chaves ML-DSA e ML-KEM em arquivo são reconhecidas.
- Novos: `--bibliotecas-cdx` para o Dependency-Track 4.x e `pqscan diagnostico`.
- Relatórios legíveis no celular. Análise com Semgrep cerca de 20% mais rápida em projetos grandes.
- Guia corporativo, vídeo, política de suporte e resultados de teste.
- Regras de `.pqscanignore` e `achados.json` da 0.5.0 continuam valendo. O `id` muda nas linhas que foram limpas, mas o antigo ainda é aceito.

## 0.5.0
- Primeira versão pública.
- Proteções: links simbólicos para fora da pasta são ignorados, CSV sem injeção de fórmula, comentário de PR sem menções ou HTML vindos do código, validação de endereços Git e de servidores, `--ignore-arquivo` para CI.
- Página de verificação do selo acessível pelo teclado e por leitor de tela.

## 0.4.x
- Selo pós-quântico de documentos (ML-DSA-65 + Ed25519) e página de verificação offline.
- Ajustes depois do teste em projetos reais: ignora ambientes virtuais, trata trust stores, MD5/SHA-1 usados como identificador ou cache, `# nosec`, código de teste.

## 0.3.0
- Relatório executivo, modo de comparação (`--comparar-com`), `--falhar-em`, GitHub Action e modelos para GitLab e Azure DevOps.

## 0.2.0
- Semgrep, leitura de dependências, `.pqscanignore` e benchmark de 100 casos.

## 0.1.0
- Inventário criptográfico de código, certificados, chaves, configurações e servidores TLS, com CBOM CycloneDX 1.6.
