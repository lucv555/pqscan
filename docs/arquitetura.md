# Arquitetura

```text
pasta, URL Git ou servidor
        │
        ▼
 scanners/  code (texto e Semgrep) · dependencies · files · configs · tls
        │   cada um devolve uma lista de Finding (model.py)
        ▼
 ignore.py        aplica .pqscanignore
 privacidade.py   limpa trechos, URLs e caminhos       ◄── nada sai sem passar aqui
 risk.py          risco, prioridade e nota
        ▼
 output/    cbom.json · relatorio.html · executivo.html · achados.csv · achados.json · resumo.md
```

O `selo/` (assinatura de documentos) é independente do inventário.

## Limites de confiança

O código analisado é tratado como hostil: só é lido, nunca executado. Links que saem da pasta são ignorados, arquivos acima de 2 MB são pulados e o que vai para HTML, CSV ou Markdown é escapado. O detalhe está no [SECURITY.md](../SECURITY.md).

Não há banco de dados, serviço ou estado guardado entre execuções. O único arquivo que persiste no projeto analisado é o `.pqscanignore`.

## Contratos

Códigos de saída:

| Código | Significado |
|---|---|
| 0 | Terminou. Pode haver achados |
| 1 | Erro de uso, ou varredura incompleta: nenhum alvo abriu, ou algum falhou com `--falhar-em` ligado |
| 2 | Opção ou argumento inválido |
| 3 | `--falhar-em` encontrou achado daquele nível ou acima |
| 4 | `selo verificar`: o documento, a assinatura ou a chave não confere |

Campos do `achados.json`, com valores inventados:

```json
{
  "ferramenta": "pqscan", "versao": "0.7.0", "organizacao": "Empresa Exemplo", "nota": 90,
  "contagem": {"CRITICO": 1, "ALTO": 0, "MEDIO": 0, "BAIXO": 0, "OK": 0},
  "achados": [{
    "id": "0123456789ab", "source": "code", "location": "sistema/app.py:17",
    "algorithm": "MD5", "primitive": "hash", "risk": "CRITICO", "priority": 4,
    "context": "h = hashlib.md5(\"***\")", "extra": {"impressao": "0123456789abcdef"}
  }]
}
```

O `id` muda se a linha mudar de lugar e serve para o `.pqscanignore`. A `impressao` não muda com a linha e serve para comparar duas análises.
