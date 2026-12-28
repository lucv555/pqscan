# Como contribuir

```bash
git clone https://github.com/lucv555/pqscan.git
cd pqscan
python -m venv .venv
. .venv/bin/activate          # no Windows: .venv\Scripts\activate
pip install -e ".[dev,semgrep]"
ruff check .
mypy
pytest
```

- **Regra nova:** edite o YAML da linguagem em `pqscan/rules/` e o equivalente em `pqscan/rules/semgrep/`, com o mesmo id. Acrescente em `tests/benchmark/casos.yaml` um caso que deve ser encontrado e um parecido que não deve.
- **Correção:** escreva primeiro um teste que falhe, depois a correção.
- **Dados de teste:** só inventados. Nada de código, certificado, senha ou nome real. As chaves em `tests/fixtures/` foram geradas para o teste e não protegem nada.
- **Relatórios:** qualquer campo novo precisa passar por `pqscan/privacidade.py` e por `tests/test_privacidade.py`.
- **Dependência nova:** evite. Se for necessária, a licença precisa ser compatível com Apache-2.0.

Ao enviar, você concorda que a contribuição fica sob a licença [Apache-2.0](LICENSE).

Se mudar a tela dos relatórios, regrave os exemplos, os prints e o vídeo com `node scripts/gerar_video.js caminho/do/pqscan`.
