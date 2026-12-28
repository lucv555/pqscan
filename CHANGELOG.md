# Mudanças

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
