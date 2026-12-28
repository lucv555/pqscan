# Privacidade

O pqscan roda na sua máquina e não envia dados para o projeto nem para ninguém. Não há telemetria, conta, cadastro ou servidor.

## Quando ele usa a internet

Só em dois casos, sempre pedidos por você: clonar um repositório cujo endereço Git você informou e testar os servidores que você listou, com a opção `--autorizado`. O Semgrep é chamado com as estatísticas de uso e a consulta de versão desligadas.

## O que vai para os relatórios

- Nome da pasta analisada, caminho do arquivo dentro dela e número da linha.
- Algoritmo, tamanho da chave, risco e recomendação.
- Um trecho limpo da linha. Texto entre aspas só aparece se for vocabulário de criptografia, como `"AES/CBC/PKCS5Padding"`. O resto vira `***`. Comentários não aparecem.
- De arquivos de configuração, só a chave e o valor que indicam o algoritmo.
- De certificados, o titular, o emissor, a validade e a impressão digital.
- Bibliotecas de criptografia e suas versões.

| No código | No relatório |
|---|---|
| `hashlib.md5("SENHA-FICTICIA-123".encode())` | `hashlib.md5("***".encode())` |
| `JWT_ALG=RS256 JWT_SECRET=SENHA-FICTICIA-4` | `JWT_ALG=RS256` |
| `https://usuario:token@exemplo.test/x.git` | `https://exemplo.test/x.git` |
| `CN=FULANO DE TAL:00000000191` (certificado de pessoa física) | `CN=***:***` |

O conteúdo de chaves privadas nunca é gravado. Também são retirados o endereço de e-mail, o CPF com pontuação e a pasta do usuário (`C:\Users\nome` vira `~`).

## O que a limpeza não cobre

- **Nomes de arquivos e pastas.** `certificados/maria-souza.pfx` aparece assim, porque sem o caminho ninguém acha o problema.
- **Nome de pessoa em certificado que não segue o padrão ICP-Brasil** (`NOME:CPF`).
- **Nomes de variáveis, funções e servidores internos.**
- **Texto solto dentro de um bloco de várias linhas**, quando a linha não tem aspas nem sinal de atribuição.

Um inventário de criptografia mostra onde estão os pontos fracos do sistema. Trate os relatórios como documento interno, mesmo sem senhas. Antes de mandar para fora, abra o `achados.csv` e confira as colunas `local` e `contexto`.

## Guarda e exclusão

Os relatórios ficam só na pasta de `--out` (por padrão, `saida/`). Apagar a pasta apaga tudo. O clone de um endereço Git vai para uma pasta temporária, removida no fim. Na GitHub Action, os relatórios ficam como artefato da execução pelo prazo configurado no seu repositório. Em repositório público, esse artefato é público para quem tem conta no GitHub.

## Relatórios feitos até a versão 0.5.0

Até a 0.5.0, a linha inteira do código ia para o relatório, com qualquer senha que estivesse nela. Se você tem relatórios dessas versões, apague ou gere de novo com a 0.6.0 ou mais nova. Se algum saiu da sua organização e a linha tinha uma senha, troque a senha.
