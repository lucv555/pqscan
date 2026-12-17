# Mudanças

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
