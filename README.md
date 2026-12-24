# filebox-backend

API de armazenamento pessoal de documentos **compactados e criptografados**, feita para rodar em
Docker num **tvbox ARM64 de baixo custo** (projeto educacional).

Cada usuário cria uma conta com `apelido` e `senha`, recebe um token e só enxerga os próprios
documentos. Os arquivos são compactados com zstd e cifrados com AES-256-GCM, usando uma chave
própria do usuário, que é protegida pela senha dele.

* Contrato da API (API-first): [`api/openapi.yaml`](api/openapi.yaml)
* Arquitetura e formato de armazenamento: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
* Chave de 2FA, backup, liberação e reversão: [`docs/OPERACAO.md`](docs/OPERACAO.md)

## Status — v0.5

| Item | Estado |
|---|---|
| Cadastro, login com token e logout | ✅ |
| Upload simples (streaming) e upload retomável em partes | ✅ |
| Compactação zstd e criptografia por usuário (envelope encryption) | ✅ |
| Listagem, metadados, download e exclusão de documentos | ✅ |
| Download com link de uso único (ticket) | ✅ |
| Isolamento entre usuários (documento de outro usuário responde `404`) | ✅ |
| Imagem Docker `scratch` para o tvbox | ✅ |
| Acesso externo via Tailscale Funnel | ✅ |
| Testes automatizados (adapters, casos de uso e fluxo HTTP) | ✅ |
| Troca de senha e chave de recuperação (documentos continuam legíveis) — v0.3 | ✅ |
| Deduplicação por usuário (um blob por conteúdo idêntico) — v0.3 | ✅ |
| Roles user/admin, admin criado no warmup, cadastro por convite, cota por usuário, limite por IP — v0.2 | ✅ |
| CI/CD (GitHub Actions: testes, release, imagem GHCR, deploy no tvbox) | ✅ |
| Frontend React: [`filebox-frontend`](https://github.com/KauaMelchioretto/filebox-frontend) | ✅ |
| [Conversão assíncrona](#conversão-de-arquivos) na API | ✅ (DOCX requer Gotenberg local) |
| [2FA com TOTP](#verificação-em-duas-etapas-2fa) e códigos de reserva — v0.5 | ✅ (desligado por padrão) |
| [Gestão de contas](#gestão-de-contas) pelo administrador: inativar, excluir documento e excluir conta — v0.5 | ✅ |
| Conversão de uma aba de [XLSX para CSV](#xlsx-para-csv) — v0.5 | ✅ |

## Primeiro acesso: conta de administrador

Não existe conta padrão nem senha embutida. O admin é criado (ou um usuário existente é promovido)
**no início do processo** quando as duas variáveis estão definidas no `.env`:

```sh
FILEBOX_ADMIN_NICKNAME=admin
FILEBOX_ADMIN_PASSWORD=<senha forte, mínimo 8 caracteres>
```

O log mostra `admin account ready`. Se o usuário já existe, a senha do `.env` é ignorada (a senha
atual dele continua valendo). Depois disso a senha pode até sair do `.env`.

Com `FILEBOX_REGISTRATION=invite` (padrão) ninguém se cadastra sem convite. Fluxo da primeira conta
comum:

1. Entre como admin (no site, ou `POST /v1/auth/login`).
2. Gere um convite (**Administração › Convites**, ou `POST /v1/admin/invites`); o código aparece uma vez.
3. Passe o código à pessoa, que se cadastra em **Criar conta** com apelido, senha e convite.
4. Guarde a **chave de recuperação** mostrada após o cadastro: é o único jeito de redefinir a senha
   sem perder os documentos.

O admin criado no warmup **não recebe chave de recuperação** (ninguém a veria): gere uma em
**Conta › Chave de recuperação** logo após o primeiro login.

## Verificação em duas etapas (2FA)

Com 2FA ativo, o login pede a senha e um código de seis dígitos de um autenticador (TOTP). A ativação
entrega dez **códigos de reserva** de uso único, para quando o aparelho não estiver à mão. Eles não são a
**chave de recuperação do Filebox**, que troca a senha e não remove o 2FA. Quem perde o aparelho e todas as
reservas não recupera o acesso nesta versão.

Tudo vem desligado. Para liberar, gere a chave do servidor e avance por fases, como descreve
[`docs/OPERACAO.md`](docs/OPERACAO.md). Contas comuns criadas antes da fase 4 podem adiar a ativação sem prazo.

> **Não volte a uma versão anterior à v0.5 depois que alguém ativar o 2FA.** A versão antiga abre o banco sem
> aviso e aceita só a senha. Veja [Reversão](docs/OPERACAO.md#reversão).

## Gestão de contas

Em **Administração › Usuários › Gerenciar**, ou pelas rotas `/v1/admin/users/{id}`:

* **Inativar** bloqueia o acesso na hora e preserva documentos, cota, chaves e 2FA. **Ativar** exige novo login.
* **Excluir documento** remove um documento do usuário. Outro com o mesmo conteúdo continua legível.
* **Excluir conta** pede o apelido digitado e é definitivo. O acesso termina na hora e os arquivos saem em
  segundo plano. [Backups antigos](docs/OPERACAO.md#excluir-uma-conta) não são alterados.

As três ações de bloqueio e exclusão exigem senha (e código, com 2FA) confirmada nos últimos cinco minutos. O
administrador não vê nome, tipo nem conteúdo dos documentos: identifica cada um pela referência, a mesma que o
dono vê. Não é possível agir assim sobre a própria conta, o último administrador ativo ou o administrador do
`.env`. As ações ficam em uma trilha de auditoria sem dados privados.

## Como funciona

```
cliente ──HTTP──▶ httpapi ──▶ casos de uso (app) ──▶ ports
                                                     ├─ crypto     Argon2id, chave do usuário, cifra em blocos
                                                     ├─ compress   zstd / gzip
                                                     ├─ sqlite     usuários e metadados (modernc, Go puro)
                                                     ├─ blobstore  arquivos cifrados no disco (gravação atômica)
                                                     └─ memstore   sessões e tickets em memória
```

* **Clean/hexagonal architecture:** `domain` (regras) ← `app` (casos de uso + interfaces) ← `adapter/*`.
* **Chaves:** cada usuário tem uma chave de dados (DEK) aleatória, cifrada com uma chave derivada da
  senha (Argon2id). A DEK aberta fica **só na memória**, durante a sessão. Sem a senha do dono, nem
  quem tem acesso ao disco lê os documentos.
* **Metadados cifrados:** nome, tipo e hash do arquivo ficam cifrados no banco; ficam legíveis apenas
  tamanhos e datas.
* **Streaming de ponta a ponta:** memória constante, sem arquivo temporário em texto puro.
* **Download rápido:** com `Accept-Encoding: zstd`, o servidor envia o zstd armazenado sem
  descompactar.

### Desempenho medido no tvbox (Cortex-A53 4×1,2 GHz, 874 MB RAM, eMMC, 100 Mbit/s)

| Etapa | Velocidade |
|---|---|
| Rede (gargalo) | ~9–11 MB/s |
| zstd nível 6 / 3 | 57 / 80 MB/s |
| AES-256-GCM | ~500 MB/s |
| Leitura do eMMC | 135 MB/s |

Exemplo: um backup `.bak` de 3,3 GB leva ~5,5 min enviado cru e ~30 s se o cliente compactar antes
de enviar; backups de banco ocupam ~2–7% do tamanho original.

## Endpoints

| Método | Rota | Descrição |
|---|---|---|
| GET | `/healthz`, `/readyz` | Saúde e prontidão |
| POST | `/v1/auth/register` | Cria usuário `{nickname, password}` |
| POST | `/v1/auth/login` | Retorna `access_token` (Bearer) ou um desafio de 2FA, conforme `status` |
| POST | `/v1/auth/mfa/verify` | Conclui o login com código TOTP ou de reserva |
| POST | `/v1/auth/mfa/enroll/start`, `/confirm` | Configura ou troca o autenticador |
| POST | `/v1/auth/reauthenticate` | Confirma a identidade por cinco minutos |
| POST | `/v1/me/mfa/recovery-codes/regenerate`, `/v1/me/mfa/disable`, `/v1/me/mfa/reminder/snooze` | Novas reservas, desativar, adiar o lembrete |
| POST | `/v1/auth/recover` | Nova senha com a chave de recuperação; devolve uma nova chave e revoga as sessões |
| POST | `/v1/me/password` | Troca a senha (recifra só a chave do usuário); revoga as outras sessões |
| POST | `/v1/me/recovery-key` | Gera nova chave de recuperação (confirma a senha) |
| POST | `/v1/auth/logout` | Revoga o token |
| GET | `/v1/me` | Usuário e uso de armazenamento |
| GET / POST | `/v1/documents` | Lista / envia (corpo cru; `Content-Encoding` identity, gzip ou zstd) |
| GET / DELETE | `/v1/documents/{id}` | Metadados / exclui |
| GET | `/v1/documents/{id}/content` | Baixa o documento |
| GET | `/v1/documents/{id}/conversions` | Lista os destinos disponíveis |
| POST | `/v1/documents/{id}/conversions` | Enfileira uma conversão |
| GET | `/v1/conversions/{id}` | Consulta o andamento e o ID da cópia |
| POST | `/v1/documents/{id}/download-ticket` | Cria link de download de uso único |
| GET | `/v1/downloads/{ticket}` | Baixa pelo ticket (sem header de auth) |
| POST | `/v1/uploads` | Inicia upload retomável |
| GET / DELETE | `/v1/uploads/{id}` | Progresso / cancela |
| PUT | `/v1/uploads/{id}/chunks/{index}` | Envia uma parte |
| POST | `/v1/uploads/{id}/complete` | Finaliza e cria o documento |
| GET | `/v1/documents/{id}/sheets` | Abas visíveis de um XLSX armazenado |
| POST | `/v1/convert`, `/v1/convert/sheets` | Conversão avulsa e abas de um XLSX enviado |
| GET / POST | `/v1/admin/invites` | Lista / cria convites (`DELETE /{id}` revoga) |
| GET | `/v1/admin/users` | Lista as contas |
| GET / PATCH | `/v1/admin/users/{id}` | Consulta / altera a cota |
| POST | `/v1/admin/users/{id}/deactivate`, `/activate`, `/deletion` | Inativa, ativa, exclui a conta |
| GET | `/v1/admin/users/{id}/documents` | Documentos da conta, sem dados privados |
| DELETE | `/v1/admin/users/{id}/documents/{document_id}` | Exclui um documento |

Erros seguem a RFC 9457 (`application/problem+json`) com um campo `code` estável.

## Rodando localmente

Requer Go 1.27+.

```sh
FILEBOX_DATA_DIR=./data go run ./cmd/filebox     # sobe em :8080
go test ./...                                     # testes
```

| Variável | Padrão |
|---|---|
| `FILEBOX_ADDR` | `:8080` |
| `FILEBOX_DATA_DIR` | `/data` |
| `FILEBOX_CORS_ORIGINS` | vazio (origens separadas por vírgula) |
| `FILEBOX_MAX_UPLOAD_BYTES` | 5 GiB (em bytes) |
| `FILEBOX_MIN_FREE_BYTES` | 512 MiB (em bytes) |
| `FILEBOX_ARGON2_MEMORY_KIB` | 65536 |
| `FILEBOX_MFA_KEYS_FILE` ou `FILEBOX_MFA_KEYS` | vazio (sem 2FA) |
| `FILEBOX_MFA_ENROLLMENT`, `_REMINDERS`, `_REQUIRE_ADMIN`, `_REQUIRE_NEW_ACCOUNTS` | `off` ([efeitos](docs/OPERACAO.md#variáveis)) |

### Benchmark HTTP local

Com Go e Python 3.9 ou superior, execute na raiz do repositório.

```sh
python scripts/benchmark_http.py --concurrency 1 4 16 --rounds 3 --payload-mib 1
```

O script compila e inicia uma instância em loopback com banco e arquivos temporários. Mede listagem
de 10 documentos, upload direto e download. Por padrão, cada rodada faz 800 listagens e 64 operações
de cada tipo de transferência. A tabela mostra a mediana entre rodadas dos percentis p50 e p95,
requisições por segundo e MiB/s para transferências. Consulte `--help` para ajustar a quantidade de
requisições por rodada.

O cliente e o servidor dividem a mesma máquina. O limite por IP fica desativado nessa instância e o
teste usa os endpoints HTTP reais. Para medir o TV box, rode o benchmark no próprio dispositivo com o
mesmo volume de dados. O teste local não inclui a rede externa nem o Tailscale Funnel.

## Deploy no tvbox (Docker)

O tvbox não tem Go nem memória para compilar, então o binário é compilado no PC e a imagem é
montada na box apenas com ele:

```sh
# no PC
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o dist/filebox-linux-arm64 ./cmd/filebox
scp dist/filebox-linux-arm64 compsteam@<tvbox>:filebox/dist/
scp deploy/Dockerfile.prebuilt compsteam@<tvbox>:filebox/Dockerfile

# na box (~/filebox, com docker-compose.yml e .env de deploy/)
sudo docker build -t filebox-backend:local .
sudo docker compose up -d
```

* O container escuta só em `127.0.0.1:8081`; os dados ficam em `~/filebox/data` e a chave de 2FA em
  `~/filebox/secrets` (dono uid `65532`).
* Para publicar com HTTPS na internet pelo container do Tailscale:
  `sudo docker exec vpn-tailscale tailscale funnel --bg 8081`
  (para desligar: `tailscale funnel --https=443 off`).
* O `Dockerfile` da raiz é multi-stage (compila e gera a imagem `scratch`), para uso em CI.

## CI/CD (GitHub Actions)

| Workflow | Quando | O que faz |
|---|---|---|
| [`ci.yml`](.github/workflows/ci.yml) | push na `main`, PR | gofmt, `go vet`, `go test -race` com cobertura, govulncheck, build e testes em arm64, lint do OpenAPI |
| [`release.yml`](.github/workflows/release.yml) | tag `vX.Y.Z` | binários linux arm64/amd64 + `SHA256SUMS` no GitHub Release; imagem `ghcr.io/kauamelchioretto/filebox-backend` (arm64/amd64) |
| [`deploy-tvbox.yml`](.github/workflows/deploy-tvbox.yml) | push na `main` (PR mergeado, exceto só docs) ou manual | entra na tailnet, copia o binário para o tvbox, reconstrói a imagem e espera o `/readyz` |

> O deploy migra o banco no primeiro início e não faz backup. Antes de um merge com migração, ou de reverter
> um commit, siga [`docs/OPERACAO.md`](docs/OPERACAO.md#liberação-por-fases).

Para publicar binários e imagem: `git tag v0.3.0 && git push origin v0.3.0`. O deploy no tvbox
acontece sozinho a cada merge na `main`; merges seguidos são implantados um de cada vez, em ordem.

O deploy fica **desligado** até você configurar (uma vez):

1. **Tailscale:** crie um OAuth client (escopo `auth_keys`, tag `tag:ci`), declare `tag:ci` em
   `tagOwners` e libere `tag:ci` → tvbox:22 na ACL. Secrets `TS_OAUTH_CLIENT_ID` e `TS_OAUTH_SECRET`.
2. **SSH:** gere uma chave só para o CI (`ssh-keygen -t ed25519 -f filebox-ci`) e adicione a pública
   em `~/.ssh/authorized_keys` **do usuário do deploy** (não do root). Secrets `TVBOX_SSH_KEY`
   (privada) e `TVBOX_KNOWN_HOSTS` (saída de `ssh-keyscan -t ed25519 tvbox-casa`; o nome na linha
   tem que ser igual ao `TVBOX_HOST`).
3. **sudo sem senha só para o Docker** no tvbox (o deploy usa `sudo -n docker`):
   `echo 'compsteam ALL=(root) NOPASSWD: /usr/bin/docker' | sudo tee /etc/sudoers.d/zz-filebox-deploy`.
   O prefixo `zz-` importa: o sudo aplica a **última** regra que casa, e `/etc/sudoers.d/wheel`
   (que exige senha) viria depois de um nome como `filebox-ci`. Confira com `sudo -k; sudo -n docker ps`.
   Avalie o risco: quem tiver essa chave SSH controla o Docker da box.
4. **Variável de repositório** `TVBOX_DEPLOY=true` (Settings › Secrets and variables › Actions ›
   Variables; no environment ela não vale para o `if` do job) e um environment `tvbox` com as
   variáveis `TVBOX_HOST`, `TVBOX_USER` (opcional `TVBOX_DIR`). No environment, restrinja
   *Deployment branches* à `main` e, se quiser aprovar cada deploy, ative *Required reviewers*.
5. **Ruleset da `main`:** exija PR e os checks `lint`, `test`, `vulncheck`, `build` e `contract`,
   para só implantar o que passou no CI.

## Testando a API

```sh
API=https://<seu-host>.ts.net
curl -X POST $API/v1/auth/register -H 'Content-Type: application/json' -d '{"nickname":"eu","password":"senha-forte-123","invite_code":"<código do convite>"}'
TOKEN=$(curl -s -X POST $API/v1/auth/login -H 'Content-Type: application/json' -d '{"nickname":"eu","password":"senha-forte-123"}' | jq -r .access_token)
curl -X POST "$API/v1/documents?name=a.txt" -H "Authorization: Bearer $TOKEN" --data-binary @a.txt
zstd -c grande.bak | curl -X POST "$API/v1/documents?name=grande.bak" -H "Authorization: Bearer $TOKEN" -H 'Content-Encoding: zstd' --data-binary @-
curl -H "Authorization: Bearer $TOKEN" $API/v1/documents
curl --compressed -H "Authorization: Bearer $TOKEN" -o saida.txt $API/v1/documents/<id>/content
```

### Consultando o banco (somente leitura)

A imagem é `scratch` (sem shell), então use um container temporário na box:

```sh
sudo docker run --rm -it -v /home/compsteam/filebox/data:/data alpine:3.20 \
  sh -c "apk add -q sqlite && sqlite3 /data/filebox.db"
```

## Conversão de arquivos

O Filebox cria uma cópia cifrada na conta do usuário e preserva o original. A API usa a extensão,
o tamanho e os conversores habilitados para listar os destinos. O worker valida o conteúdo.

| Origem | Destino | Entrada máxima | Comportamento |
|---|---|---|---|
| XLSX | CSV | 4 MiB | Uma aba visível. Até 100 mil linhas, 200 mil células e 32 MiB descompactados. [Regras](#xlsx-para-csv). |
| CSV | XLSX | 2 MiB | Vírgula ou ponto e vírgula. Até 200 mil células de texto, inclusive fórmulas e zeros à esquerda. |
| DOCX | PDF | 4 MiB | Requer o serviço local abaixo. Até 1.024 entradas ZIP e 24 MiB descompactados. |
| JPEG ou JPG | PNG | 6 MiB | Até 4 milhões de pixels e 8.192 por lado. |
| PNG | JPEG | 6 MiB | Mesmos limites. Fundo branco para transparência. |
| TXT | MD | 2 MiB | Preserva quebras de linha e escapa marcação. |
| MD | HTML | 256 KiB | CommonMark em uma página HTML, com HTML bruto desabilitado. |
| HTML | MD | 256 KiB | Converte a estrutura do texto. Estilos e scripts não são preservados. |

Use UTF-8 para texto e CSV. A saída deve caber em 16 MiB, no limite de upload e na cota da
conta. O processamento aceita até oito pedidos em andamento e executa um por vez, por até
60 segundos. O histórico fica disponível por 24 horas. A cópia permanece até ser excluída.

Exemplo com `curl` e `jq`, usando um Markdown já enviado, seu ID em `ID` e a sessão em `TOKEN`.

```sh
api=http://localhost:8080/v1
auth="Authorization: Bearer $TOKEN"
url="$api/documents/$ID/conversions"
curl -fsS -H "$auth" "$url"                       # {"targets":["html"]}
job=$(curl -fsS -H "$auth" -H 'Content-Type: application/json' \
  -d '{"target_format":"html"}' "$url" | jq -er .id)
while true; do
  state=$(curl -fsS -H "$auth" "$api/conversions/$job") || exit 1
  case $(echo "$state" | jq -r .status) in
    queued|running) sleep 1 ;;
    succeeded) output=$(echo "$state" | jq -er .output_document_id); break ;;
    *) echo "$state" | jq -r .error_code; exit 1 ;;
  esac
done
curl -fsS -H "$auth" "$api/documents/$output/content" -o copia.html
```

O POST retorna `202`. Destino incompatível retorna `422`, entrada grande demais `413` e fila
cheia `429`. Consulte os códigos de falha no [OpenAPI](api/openapi.yaml). A autorização do
pedido vale por dois minutos e exige a sessão original ativa. Logout, expiração ou reinício
podem encerrar o pedido com `authorization_expired`. Nesse caso, faça login e envie outro pedido.

### XLSX para CSV

Cada CSV leva **uma aba visível**. Com mais de uma, liste em `GET /v1/documents/{id}/sheets` e envie o
`index` escolhido em `sheet`; sem ele a resposta é `422 sheet_required`. O nome da aba entra no nome do
arquivo quando há escolha. Abas ocultas nunca são exportadas. Linhas e colunas ocultas são, com aviso.

| Conteúdo | No CSV |
|---|---|
| Arquivo | UTF-8 sem BOM, vírgula, registros terminados em CRLF, vazios mantidos na posição |
| Texto | Como armazenado, inclusive zeros à esquerda e quebras de linha |
| Número | Decimal com ponto, sem moeda, porcentagem ou milhar: `12,5%` vira `0.125`. Frações são arredondadas a 15 dígitos significativos, como o Excel mostra |
| Data e hora | `2026-12-24`, `08:30:00` ou `2026-12-24T08:30:00`; duração em `HH:MM:SS`. Frações de segundo só quando o formato da célula as mostra. Número que não cabe numa data sai como número |
| Booleano e erro | `TRUE` ou `FALSE`; erros como texto (`#DIV/0!`) |
| Fórmula | O último valor salvo, que pode estar desatualizado. Nada é recalculado nem executado |

Fórmula sem valor salvo falha com `formula_without_cache`: abra a planilha, recalcule, salve e envie de novo.
Arquivo com senha falha com `password_protected`.

**Proteção contra fórmulas no CSV.** Planilhas podem executar textos que começam com `=`, `+`, `-` ou `@`.
Esses textos, os de largura total equivalentes e os iniciados por tabulação ou quebra de linha recebem um
apóstrofo na frente (`=1+1` vira `'=1+1`) e o aviso `formula_text_escaped`. O mesmo vale depois de `;`,
tabulação ou quebra de linha dentro do texto (`a;=1+1` vira `a;'=1+1`), porque o Excel em português separa
o CSV por `;`. Isso inclui itens de lista
(`- item` numa nova linha vira `'- item`). Células numéricas e textos que são só um número, como `-7`, não mudam. Quem lê o CSV por programa deve considerar esse apóstrofo.

A conversão pode devolver avisos em `warnings` (ou no cabeçalho `X-Conversion-Warnings`, na avulsa):
`formatting_lost`, `formula_cached_values`, `formula_text_escaped` e `hidden_rows_or_columns_included`.

### Conversão avulsa

`POST /v1/convert?name=relatorio.docx&target=pdf` converte o corpo da requisição e devolve o
arquivo convertido na resposta, sem gravar o original nem a cópia e sem usar a cota. Os pares
e limites são os da tabela; `GET /v1/convert/formats` lista os pares e informa em `available`
se o conversor está configurado. O servidor converte um arquivo por vez, dividindo a vez com
os pedidos da fila. Uma requisição espera até 20 segundos, com no máximo duas aguardando;
depois disso recebe `429`. As falhas usam os códigos dos pedidos (`invalid_file`, `timeout`…).

```sh
curl -fsS -H "$auth" --data-binary @notas.md \
  "$api/convert?name=notas.md&target=html" -o notas.html
```

### DOCX para PDF no TX9

O [TX9 P281](https://github.com/rbeninca/tvbox/blob/main/docs/hardware.md) tem 1 GB de RAM e
8 GB de eMMC. Para evitar o custo do LibreOffice nas instalações que não usam DOCX, a API
só oferece PDF quando configurada com o [Gotenberg para ARM64](https://gotenberg.dev/docs/getting-started/installation).
O [arquivo Compose adicional](deploy/docker-compose.office.yml) configura a URL interna
`FILEBOX_GOTENBERG_URL=http://gotenberg:3000`. Use os dois arquivos na pasta `deploy`
com `docker compose -f docker-compose.yml -f docker-compose.office.yml up -d`.
Em desenvolvimento com API fora do Docker, a URL também aceita `http://127.0.0.1:3000`.
Sem essa configuração, o GET de destinos de um DOCX retorna
`{"targets":[],"unavailable_reason":"converter_not_configured"}`. Um POST para PDF
retorna `422` com o código `converter_not_configured`.

O serviço recebe o DOCX em claro pela rede interna, com nome fixo, sem token e sem acesso ao
volume de documentos. Usa diretórios temporários em memória e um limite de 288 MiB. Verifique
o espaço da imagem, a memória e o layout de documentos representativos no aparelho antes de
habilitá-lo em produção. Fontes ausentes podem alterar a paginação.

Capturas de tela coladas como objeto OLE ficam no DOCX sem compressão e em duplicidade, e o
LibreOffice pode passar do limite de memória ao abri-las. Antes do envio, a API troca esses
bitmaps por PNG na cópia enviada ao conversor, sem alterar o documento armazenado. Imagens
comuns e outros objetos, como planilhas incorporadas, seguem sem mudança. Se ainda assim
faltar memória, o pedido falha com `limit_exceeded`.

### Medição no aparelho

Execute os dois comandos na mesma máquina ARM64 com o Go do projeto e Python 3.11 ou superior.
O benchmark usa uma instância temporária e credenciais de teste.

```sh
python3 scripts/benchmark_http.py --concurrency 1 4
python3 scripts/benchmark_http.py --concurrency 1 4 --conversions
```

Compare os p95 de listagem, download e upload. A segunda execução mantém dois pedidos de
CSV para XLSX em circulação e informa os p95 da espera e da execução. No Linux, o script
amostra a soma do RSS da API e de seus processos de conversão a cada 50 ms, que pode contar
páginas compartilhadas duas vezes. O serviço de DOCX exige medição separada.

## Limitações conhecidas

* Reiniciar o container desloga todos (as chaves abertas só existem na memória) — intencional.
* Senha **e** chave de recuperação perdidas = documentos irrecuperáveis (por design).
* Autenticador **e** todos os códigos de reserva perdidos = conta sem acesso.
* Cobertura de testes do upload retomável na camada `app` ainda baixa (coberto pelo teste HTTP);
  acompanhar em [#13](https://github.com/KauaMelchioretto/filebox-backend/issues/13).

## Roadmap

**Próximos passos**
- [x] **Frontend** `filebox-frontend` em React + Vite (login, documentos, conta, administração).
- [ ] Frontend: upload retomável em partes (`/v1/uploads`) e compactação no navegador
      ([#5](https://github.com/KauaMelchioretto/filebox-backend/issues/5)).
- [x] **CI/CD com GitHub Actions:** gofmt, vet, testes com `-race`, govulncheck, lint do OpenAPI,
      release com binários, imagem multi-arch no GHCR e deploy no tvbox pela tailnet.
- [ ] golangci-lint e cobertura mínima no CI
      ([#6](https://github.com/KauaMelchioretto/filebox-backend/issues/6)).
- [x] **Controle de cadastro:** convites emitidos pelo admin.
- [x] API de conversão de arquivos entre formatos compatíveis
      ([#4](https://github.com/KauaMelchioretto/filebox-backend/issues/4)).

**Segurança e dados**
- [x] Troca de senha (apenas recifra a chave do usuário) e chave de recuperação exibida no cadastro.
- [x] Limite de requisições por IP, além do bloqueio por apelido já existente.
- [ ] Rotina de verificação periódica dos arquivos (detecta corrupção no eMMC pela autenticação do AES-GCM)
      ([#7](https://github.com/KauaMelchioretto/filebox-backend/issues/7)).
- [ ] Backup externo cifrado (ex.: rclone para nuvem; os dados já saem cifrados)
      ([#8](https://github.com/KauaMelchioretto/filebox-backend/issues/8)).

**Desempenho e armazenamento**
- [ ] Cliente CLI que compacta com zstd antes de enviar (~10× mais rápido em arquivos grandes)
      ([#9](https://github.com/KauaMelchioretto/filebox-backend/issues/9)).
- [x] Deduplicação por usuário (mesmo arquivo guardado uma vez).
- [ ] Download retomável (`Range`)
      ([#10](https://github.com/KauaMelchioretto/filebox-backend/issues/10)).
- [ ] Suporte a HD/SSD externo via USB para mais espaço e menos desgaste do eMMC
      ([#11](https://github.com/KauaMelchioretto/filebox-backend/issues/11)).
- [ ] Mais variáveis de configuração (níveis de zstd, TTLs, limites de upload) e métricas
      ([#12](https://github.com/KauaMelchioretto/filebox-backend/issues/12)).

## Contribuindo

Commits seguem [Conventional Commits](https://www.conventionalcommits.org/)
(`feat`, `fix`, `docs`, `test`, `refactor`, `build`, `ci`, `chore`), e o desenvolvimento é guiado por
testes (TDD).

### Skills para agentes de IA

O [guia do repositório](AGENTS.MD) explica como navegar no código, fazer alterações e validar o
trabalho. Se o seu harness exigir outro nome para a descoberta automática, peça ao agente para ler
`AGENTS.MD` ao iniciar a tarefa.

As skills `golang-*` de `samber/cc-skills-golang` são guias opcionais para implementar e revisar código
Go com critérios consistentes. O conjunto atual cobre organização e estilo, interfaces e tratamento
de erros, testes e depuração, concorrência, segurança, desempenho, banco de dados e CI. Também oferece
referências sobre bibliotecas e ferramentas Go para tarefas que as envolvam. Carregue as skills
relacionadas à tarefa e siga as decisões registradas no projeto. Para revisar uploads, por exemplo,
consulte `golang-concurrency`, `golang-context` e `golang-testing`. A lista completa está no
[skills-lock.json](skills-lock.json).

Para restaurar as skills de um clone ou worktree novo, tenha Git e Node.js 22.20 ou superior com `npx`. Execute na raiz do repositório.

```sh
npx --yes skills@1.11.0 install --frozen-lockfile
```

O comando instala as versões registradas no lockfile em `.agents/skills/` e cria os vínculos para os
agentes detectados. Para selecionar um agente explicitamente, acrescente `--agent` com o identificador
do harness, por exemplo `--agent claude-code`. Em um harness sem descoberta de skills, abra
`.agents/skills/<nome-da-skill>/SKILL.md` sob demanda. O modo `--frozen-lockfile` exige que o conteúdo
corresponda ao lockfile e mantém o arquivo intacto. Versione o lockfile e mantenha o conteúdo instalado
localmente. [Referência da Skills CLI](https://github.com/vercel-labs/skills/blob/main/docs/commands.md#skills-install)
