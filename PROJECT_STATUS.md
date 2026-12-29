# Estado do projeto

Atualizado em 29/12/2026. Registro para continuar o trabalho sem depender de conversa anterior. Commit inicial desta etapa: `cbd0510` (v0.5.0), mais o `6210556` do PR 1 (comparativo e resumo em inglês).

**Situação:** as versões `v0.6.0`, `v0.7.0` e `v0.7.1` foram publicadas em 28/12/2026. A 0.7.0 encontra AES, HMAC, PBKDF2 e hashes em Python e Go, mais HMAC e PBKDF2 em Java, JavaScript e C#. A 0.7.1 corrige chamadas com o nome completo em Java, Kotlin e C#. O aviso privado de falhas está ligado. A `v0.8.0`, publicada em 29/12/2026, encontra SHA-2, SHA-3 e AES em C#. A `v0.9.0`, com mais assinaturas RSA e de curvas elípticas em C#, está pronta e espera a revisão e a publicação pelo mantenedor.

**Próximo passo:** convidar uma pessoa que nunca usou o pqscan para seguir o guia. Depois de publicar a 0.9.0, trocar `v0.8.0` por `v0.9.0` nos exemplos. Para o código, veja a cobertura nas propostas.

## O que foi feito

| Item | Antes | Depois | Evidência | Como desfazer |
|---|---|---|---|---|
| P0.1 Escopo, limites, licença e manutenção | Parcial: faltavam política de versões e o texto da licença das bibliotecas noble | Pronto | `README.md`, `SUPPORT.md`, `SECURITY.md`, `pqscan/selo/LICENCAS-TERCEIROS.txt` | Só documentos |
| P0.2 Relatórios sem dados privados | **Falhava:** a linha inteira do código, com senhas, ia para todos os relatórios | Pronto, com limites descritos no `PRIVACY.md` | `pqscan/privacidade.py`, `tests/test_privacidade.py` | Reverter o commit; ids e comparações antigos seguem válidos |
| P0.3 Instalação limpa e esquema | Parcial: CI em Linux e Windows, em modo de desenvolvimento | Pronto em Linux, Windows, macOS e Docker | `scripts/verificar_instalacao.py`, `TEST_RESULTS.md` | Só testes |
| P1.1 Guia, inglês, exemplos, leitura, vídeo, atualização | Parcial: havia resumo em inglês e exemplos | Pronto | `docs/guia-corporativo.md`, `README.en.md`, `docs/exemplo/`, `docs/video/` | Só documentos |
| P1.2 Ferramentas de governança | Ausente | Pronto para 3 ferramentas | `docs/interoperabilidade.md`, opção `--bibliotecas-cdx` | Deixar de usar a opção |

Outros defeitos encontrados e corrigidos, cada um com teste: relatórios do pqscan contados como achados, caminho errado aprovado com nota 100, `pom.xml` malformado derrubando a análise, chaves ML-DSA não reconhecidas e relatórios que não cabiam no celular.

## Processo 15: engenharia

| Item | Estado |
|---|---|
| Instalação reproduzível, configuração sem segredo | Feito. As versões das dependências têm mínimo, não são travadas: é uma ferramenta instalada isolada pelo pipx |
| Estilo, tipos, testes, fluxo completo e pacote no CI | Feito em `.github/workflows/testes.yml`. A [primeira execução](https://github.com/lucv555/pqscan/actions/runs/52343250998) passou |
| Falhas parciais, rede, erros úteis | Feito: código 1 em análise incompleta, mensagens com solução |
| Observabilidade | Local: tempo no fim de cada análise, avisos no relatório e `pqscan diagnostico`. Sem telemetria, por decisão |
| Atualizar e voltar atrás | Testado entre 0.5.0 e 0.6.0 |
| Backup e restauração | Não há estado próprio. O guia explica a guarda dos relatórios |
| Ambientes separados, migração de banco, painel de métricas, alertas | Não se aplicam: não há serviço, banco nem produção |

Os documentos sugeridos foram juntados quando curtos: instalação no README, API em `docs/arquitetura.md`, problemas comuns, perguntas e operação em `docs/guia-corporativo.md`.

## Processo 16: uso autônomo

| Item | Estado |
|---|---|
| Quem usa, limites, suporte, inglês, licença | Feito |
| Demonstração reiniciável e vídeo | Feito: `scripts/gerar_video.js` refaz tudo a partir de uma análise real |
| Pessoa de fora completa o fluxo sem ajuda | **Não testado.** Precisa de alguém que nunca usou, seguindo só o guia |
| Cadastro, planos, cobrança, cancelamento | Não se aplicam: ferramenta gratuita, sem oferta comercial definida |
| Medição de uso | Não se aplica: a ferramenta promete não coletar nada |

## Depende do mantenedor

1. Convidar uma pessoa para testar o guia.

## Propostas, sem compromisso

- **P2, painel de inventários.** Não recomendado agora. Equipes, responsáveis e aprovações exigem servidor, login e guarda de dados sensíveis, o que muda a promessa de rodar só na máquina do usuário. Primeiro passo barato: um campo `responsavel` em cada ativo do `pqscan.yaml`, mostrado nos relatórios e no CSV.
- **P2, cobertura.** Python, Go e o HMAC e PBKDF2 de Java, JavaScript e C# foram feitos na 0.7.0. SHA-2, SHA-3 e AES em C# entraram na 0.8.0. As assinaturas RSA e de curvas elípticas em C# entraram na 0.9.0. Faltam os casos que sobraram no [comparativo](docs/comparativo.md). Medir em projetos diferentes dos já usados.
- **P3, plano de suporte.** Sem usuários conhecidos, não há base para definir. Reavaliar quando houver cinco organizações usando ou pedidos repetidos nas issues.
