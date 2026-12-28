# Comparação com outras ferramentas de CBOM

Medição de 24/12/2026 com o pqscan 0.5.0, sem nenhum ajuste nas regras antes ou depois de ver o resultado.

Nos exemplos usados, o pqscan achou todas as chamadas vulneráveis ao computador quântico ou já quebradas, e não deu nenhum alarme falso. Como inventário completo, fica atrás da maioria: ele deixa passar HMAC e PBKDF2 nas três linguagens e, em Python e Go, também AES e parte dos hashes.

## Como foi medido

Os 100 casos do [benchmark do projeto](../tests/benchmark/casos.yaml) foram escritos junto com as regras, então não servem para comparar. Aqui foram usados os microprojetos do [BF-CBOM](https://github.com/SEG-UNIBE/BF-CBOM), da Universidade de Berna, no commit `f3e6dba`. Cada um (Java, Python e Go) tem 14 chamadas criptográficas conhecidas e 8 iscas, que são trechos parecidos com criptografia, como um comentário que cita MD5.

O gabarito, o normalizador e a pontuação são os do BF-CBOM. O pqscan entrou com um [adaptador](../tests/benchmark/bf_cbom/pqscan.yaml) de leitura CycloneDX genérica.

## Resultado

Chamadas encontradas, de 14:

| Ferramenta | Java | Python | Go | Origem do número |
|---|---|---|---|---|
| CBOMkit 2.3.0 | 14 | 8 | 14 | publicado |
| CipherRadar | 14 | 14 | 13 | publicado |
| xgrep 0.101.0 | 14 | 14 | 14 | publicado e refeito aqui |
| CryptoScan 1.5.0 | 13 | 12 | 13 | publicado e refeito aqui |
| pqcheck 0.1.0 | – | 14 | 14 | publicado |
| Q-DARPAN | 14 | – | 13 | publicado |
| SCANOSS 0.43.0 | – | – | 14 | publicado |
| securin-xbom | 12 | 13 | – | publicado |
| **pqscan 0.5.0** | **12** | **7** | **8** | medido aqui |
| cdxgen 13.5.0 | 0 | – | 9 | publicado |
| CryptobomForge 1.1.0 | – | 9 | – | publicado |
| qScan 0.12.0 | 5 | 5 | 5 | publicado |
| qelens 0.1.2 | – | 5 | – | publicado |
| Cryptarium 0.3.0 | 0 | 0 | 0 | publicado |

O traço indica linguagem que a ferramenta não declara. Os números publicados vêm do [relatório do BF-CBOM](https://github.com/SEG-UNIBE/BF-CBOM/blob/f3e6dbaf9b8e835c47cf153af93b9a69a634ede5/docs/findings.md#bar-exam-bar-micro). O xgrep e o CryptoScan foram rodados de novo aqui e deram exatamente os mesmos números. As demais não foram refeitas.

Nas três linguagens, a precisão do pqscan foi 1,00 e nenhuma isca foi marcada. Os motores Semgrep e texto deram o mesmo resultado.

## O que o pqscan perdeu

| Linguagem | Não encontrou |
|---|---|
| Java | HMAC-SHA256, PBKDF2 |
| Python | AES-GCM (128 e 256), AES-CBC, SHA-256 do `hashlib`, SHA3-256, HMAC-SHA256, PBKDF2 |
| Go | AES-GCM (128 e 256), AES-CBC, SHA-256, HMAC-SHA256, PBKDF2 |

Tudo o que ele perdeu é criptografia simétrica, hash ou derivação de chave. RSA, curvas elípticas, Ed25519, 3DES, SHA-1 e MD5 foram encontrados em todas as linguagens onde aparecem (8 de 8 em Java, 7 de 7 em Python, 8 de 8 em Go). Isso combina com o foco em migração, mas o AES-128 é classificado como risco médio pelo próprio pqscan e deveria aparecer.

## Limites desta comparação

- São três arquivos pequenos. Código real é mais variado, e o estudo do BF-CBOM em 162 repositórios não foi repetido com o pqscan.
- Os autores do BF-CBOM informam que os trechos e o gabarito foram escritos com ajuda de IA.
- JavaScript, C#, Kotlin, certificados, configurações e TLS não são avaliados por esses projetos.
- Tempo de execução não foi comparado: as ferramentas rodaram em máquinas diferentes.

## Como repetir

```bash
pip install -e ".[dev,semgrep]"
git clone https://github.com/SEG-UNIBE/BF-CBOM
git -C BF-CBOM checkout f3e6dbaf9b8e835c47cf153af93b9a69a634ede5
python tests/benchmark/bf_cbom/comparar.py BF-CBOM
```
