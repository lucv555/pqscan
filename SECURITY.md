# Segurança

## Como avisar sobre uma falha

Não abra uma issue pública para falhas de segurança. Use o botão **Report a vulnerability** na aba **Security** deste repositório (aviso privado do GitHub). Descreva o problema, a versão e, se der, um exemplo que reproduza.

A resposta inicial sai em até 7 dias.

## O que o pqscan faz e não faz

- Só lê arquivos. Não executa o código que analisa nem instala as dependências dele.
- Ignora links simbólicos que apontam para fora da pasta analisada.
- Só acessa a rede quando você pede: para clonar um repositório (`https://`, `ssh://` ou `git@`) e para testar servidores TLS. O teste de servidores exige a opção `--autorizado`. Teste apenas servidores seus, públicos ou com autorização por escrito.
- Nunca grava o conteúdo de chaves privadas nos relatórios. Grava só o tipo, o tamanho e onde a chave está.
- Os relatórios HTML não carregam nada da internet e bloqueiam qualquer conexão externa (Content-Security-Policy).
- No CI, o modo `--ignore-arquivo` faz valer só as regras de supressão da branch de destino, para que um pull request não consiga esconder os próprios achados.

## Selo de documentos

A chave privada é gravada com senha (PKCS#8 cifrado) e com permissão só para o dono no Linux e no macOS. A data do selo vem do relógio de quem assina; não há carimbo de tempo de terceiros.
