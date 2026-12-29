# Guia para organizações

Para quem vai usar o pqscan numa empresa ou órgão público. Não é preciso conhecer criptografia para seguir. O vídeo de [1 minuto](video/demonstracao.mp4) mostra o caminho inteiro.

## 1. Antes de começar

- **Autorização.** Analise só código e servidores seus ou com autorização por escrito.
- **Onde rodar.** No computador de quem já tem acesso ao código. Os dados não saem dele ([privacidade](../PRIVACY.md)).
- **O que instalar.** Python 3.12 ou mais novo e pipx. O passo a passo está no [README](../README.md#instalação).
- **Quem participa.** Uma pessoa que roda, um responsável por sistema e alguém que decide prazos.

Confira a instalação dentro da pasta do pqscan. No fim deve aparecer "Instalação aprovada.":

```bash
python scripts/verificar_instalacao.py
```

## 2. Primeiro piloto

Escolha **um** sistema, de preferência exposto à internet ou com dado sensível.

```bash
pqscan init
```

Abra o `pqscan.yaml` criado e ajuste o nome da organização, a pasta do sistema e a importância dele. Apague a parte `hosts` se não for testar servidores. Depois rode:

```bash
pqscan all --config pqscan.yaml --out inventario-2027-01
```

Há um [exemplo pronto de cada relatório](exemplo), feito com uma empresa inventada.

## 3. Como ler o resultado

![Lista de achados do relatório técnico](img/achados.png)

1. **Comece pelo `executivo.html`.** Ele diz a nota e os dez maiores riscos.
2. **Abra o `relatorio.html` e filtre por "Crítico".** São os que já dá para quebrar hoje, sem computador quântico.
3. **Olhe a coluna Local.** É o arquivo e a linha. Passe o mouse para ver o trecho.
4. **Confirme com quem conhece o sistema.** A ferramenta aponta o uso, não sabe a intenção.

| Coluna | Como interpretar |
|---|---|
| Risco | Crítico: já dá para quebrar. Alto: o computador quântico quebra. Médio: margem menor. Baixo e OK: não exigem ação agora |
| Prioridade | De 0 a 7. Sobe se o sistema está na internet, tem dado sensível ou guarda segredo por muitos anos |
| Confiança | Alta: a estrutura do código confirma. Média ou baixa: confira antes de abrir tarefa |

**O que a nota não diz.** Ela serve para comparar o mesmo sistema ao longo do tempo. Não compare sistemas de tamanhos diferentes. Nota 100 quer dizer "nada foi encontrado no que a ferramenta analisa", não "está seguro": veja as [limitações](../README.md#limitações). O pqscan não é auditoria nem certificação.

## 4. Do achado à correção

| Situação | O que fazer |
|---|---|
| Crítico confirmado | Abrir tarefa com o `id`, o local e a recomendação. Prazo sugerido: até 6 meses |
| Alto | Entrar no plano de migração. O roteiro em fases está no relatório técnico |
| Falso positivo | `pqscan ignorar <id> --motivo "por quê"` na pasta do sistema, com revisão de outra pessoa |
| Não dá para trocar agora | Registrar quem aceitou o risco e até quando. O pqscan não controla isso |

Trocar criptografia pode tornar dados antigos ilegíveis. Teste em homologação e tenha cópia de segurança antes de mudar.

## 5. Impedir que o problema volte

A integração com GitHub, GitLab e Azure DevOps reprova mudanças que trazem criptografia fraca nova e deixa passar o que já existia. O modelo está no [README](../README.md#integração-contínua). Comece sem bloquear, com `falhar-em` vazio, por duas semanas.

Repita a análise a cada três meses e compare:

```bash
pqscan all --config pqscan.yaml --out inventario-2027-04 --comparar-com inventario-2027-01/achados.json
```

O segundo resultado mostra só o que é novo. Para a nota geral, rode também sem `--comparar-com`.

## 6. Guardar e compartilhar

O relatório mostra os pontos fracos do sistema: trate como documento interno. Guarde a pasta de cada análise junto com o `pqscan.yaml` e o `.pqscanignore`, onde a organização já faz cópia de segurança. Para testar a cópia, restaure em outra pasta e use o `achados.json` num `--comparar-com`.

Para levar a outra ferramenta, veja [interoperabilidade](interoperabilidade.md).

## 7. Atualizar e voltar atrás

```bash
cd pqscan
git fetch --tags
git checkout v0.7.1                    # a versão que você quer
pipx install --force ".[semgrep]"
python scripts/verificar_instalacao.py
```

Leia o [CHANGELOG](../CHANGELOG.md) antes. Para voltar, repita com a versão anterior, sem a última linha se ela não existir naquela versão. Regras de `.pqscanignore` e relatórios da 0.5.0 funcionam na 0.6.0 e nas seguintes. No caminho inverso, alguns achados podem reaparecer como novos. E a 0.5.0 grava linhas de código inteiras nos relatórios, então só volte a ela por pouco tempo.

## 8. Problemas comuns

| Sintoma | Causa e solução |
|---|---|
| `pqscan: command not found` | Rode `pipx ensurepath` e abra outro terminal |
| `requires a different Python` | Instale o Python 3.12 ou mais novo e use `pipx install --python python3.12 ".[semgrep]"` |
| "Análise de código: regex" | O Semgrep não está instalado. Funciona, com mais alarmes falsos |
| "Varredura incompleta" | Um caminho não abriu. O aviso acima diz qual |
| "Não consegui gravar os relatórios" | Sem permissão na pasta. Use `--out` com outra |
| "Teste pós-quântico: não verificado" | Falta o OpenSSL 3.5. Use a imagem Docker |
| Sistema grande demorando | Com Semgrep, 2.000 arquivos levaram cerca de 1 minuto e meio no nosso teste. `--motor regex` levou 2 segundos |
| Arquivo não aparece | Pastas como `node_modules`, `venv`, `build` e `vendor` e arquivos acima de 2 MB ficam de fora |

Para pedir ajuda, rode `pqscan diagnostico` e cole a saída, que só tem versões. Os canais estão em [SUPPORT.md](../SUPPORT.md).

## 9. Parar de usar

`pipx uninstall pqscan` remove o programa. Apague as pastas de relatório e, se quiser, os arquivos `pqscan.yaml` e `.pqscanignore`. Não há conta nem dado guardado em outro lugar.
