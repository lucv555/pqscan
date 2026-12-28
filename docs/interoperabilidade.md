# Uso com ferramentas de governança

Teste de 28/12/2026 com o inventário do sistema de demonstração: 48 componentes, sendo 34 de criptografia e 14 bibliotecas.

| Ferramenta | Versão | `cbom.json` | `bibliotecas.cdx.json` |
|---|---|---|---|
| Esquema oficial CycloneDX 1.6 | schema da especificação | Válido | Válido |
| CycloneDX CLI, `validate` | 0.33.1 | Válido | não testado |
| cyclonedx-python-lib, ler e gravar | 11.14.0 | Volta com os 48 componentes iguais | não testado |
| CycloneDX CLI, JSON para XML e de volta | 0.33.1 | Falha: a ferramenta grava campos vazios que o esquema não aceita, e o resultado não valida | não testado |
| OWASP Dependency-Track, importar e exportar | 4.14.8 | **Recusado.** Essa versão não conhece o tipo `cryptographic-asset` | Aceito: 14 de 14 bibliotecas de volta, com versão e propriedades |

Não foram testados: IBM CBOMkit, ServiceNow e outras ferramentas comerciais.

## Dependency-Track

```bash
pqscan code ./meu-sistema --bibliotecas-cdx bibliotecas.cdx.json
```

1. Crie um projeto só para isso, por exemplo "Meu sistema (criptografia)". Um envio **substitui** os componentes do projeto, então não use o projeto onde está o seu SBOM completo.
2. Na aba Components, envie o `bibliotecas.cdx.json`.
3. As propriedades `pqscan:risco` e `pqscan:recomendacao` aparecem em cada componente.

Esse arquivo leva só as bibliotecas. Algoritmos, certificados e protocolos continuam no `cbom.json` e nos relatórios. O Dependency-Track aceita o arquivo sem erro visível mesmo quando o processamento falha depois; se o projeto ficar vazio, você enviou o `cbom.json` por engano.

A versão da biblioteca é a escrita no manifesto. Uma faixa como `^9.0.2` vira `9.0.2`, que pode não ser a versão instalada.

## Planilha e gestão de serviços

O `achados.csv` abre direto no Excel em português (separador `;`). Para importar em outra ferramenta, informe separador `;` e codificação UTF-8. Use a coluna `id` como chave.

## Como repetir

```bash
docker run -d --name dt-teste -p 18081:8080 dependencytrack/apiserver:4.14.8
python tests/interoperabilidade/dependency_track.py docs/exemplo/bibliotecas.cdx.json http://localhost:18081
docker rm -f dt-teste
```

O script espera um servidor recém-criado e só aceita endereço local.
