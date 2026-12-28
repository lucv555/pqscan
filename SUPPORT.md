# Suporte e manutenção

O pqscan é um projeto gratuito, mantido por uma pessoa no tempo livre. Não há contrato, prazo garantido nem plano pago.

| Assunto | Onde |
|---|---|
| Dúvida de uso | [Guia corporativo](docs/guia-corporativo.md), depois uma [issue](https://github.com/lucv555/pqscan/issues) |
| Erro ou falso positivo | [Issue](https://github.com/lucv555/pqscan/issues) com a saída de `pqscan diagnostico` e um exemplo inventado que reproduza |
| Falha de segurança | Aviso privado, como explica o [SECURITY.md](SECURITY.md) |

Nunca anexe um relatório real da sua organização numa issue: ela é pública. A saída de `pqscan diagnostico` pode ser colada, porque só tem versões.

## Política de versões

- Só a versão mais nova recebe correções.
- Enquanto a versão começar com `0.`, uma mudança no segundo número (0.5 para 0.6) pode alterar comportamento. O [CHANGELOG](CHANGELOG.md) avisa. Mudança só no terceiro número corrige sem quebrar.
- O formato do `cbom.json` segue o CycloneDX. O `achados.json` aceita comparação com arquivos de versões anteriores.
- Funciona em Python 3.12 ou mais novo. Os sistemas testados estão em [TEST_RESULTS.md](TEST_RESULTS.md).
