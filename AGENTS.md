# Instruções para assistentes de código

Leia primeiro o [PROJECT_STATUS.md](PROJECT_STATUS.md): ele diz o que está pronto e qual é o próximo item.

- Comandos: `pip install -e ".[dev,semgrep]"`, `ruff check .`, `mypy`, `pytest`. A conferência completa é `python scripts/verificar_instalacao.py`.
- Textos para o usuário, documentação e nomes no código ficam em português.
- Escopo: inventário de criptografia, relatórios, CBOM e selo de documentos. O pqscan só lê: não explora falhas, não quebra cifras e não altera o sistema analisado.
- Nenhum teste comum pode depender de internet, conta ou credencial real. Use só dados inventados.
- Nada do código analisado vai para uma saída sem passar por `pqscan/privacidade.py`.
- Não mude o cálculo do `id` e da `impressao` dos achados sem manter a leitura dos antigos: os `.pqscanignore` e as comparações dependem deles.
- `pqscan/selo/verificador.html` é gerado. Edite `web/verificador/` e rode `npm ci && npm run build`.
- Não publique versão, não crie tag e não envie nada em nome do mantenedor sem autorização.
