# filebox-backend

API de armazenamento pessoal de documentos **compactados e criptografados**, feita para rodar em
Docker num **tvbox ARM64 de baixo custo** (projeto educacional).

Cada usuário cria uma conta com `apelido` e `senha`, recebe um token e só enxerga os próprios
documentos. Os arquivos são compactados com zstd e cifrados com AES-256-GCM, usando uma chave
própria do usuário, que é protegida pela senha dele.

* Contrato da API (API-first): [`api/openapi.yaml`](api/openapi.yaml)
* Arquitetura e formato de armazenamento: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

## Status — v0.3

| Item | Estado |
|---|---|
| Cadastro, login com token e logout | ✅ |
| Upload simples (streaming) e upload retomável em partes | ✅ |
| Compactação zstd e criptografia por usuário (envelope encryption) | ✅ |
| Listagem, metadados, download e exclusão de documentos | ✅ |
| Download com link de uso único (ticket) | ✅ |
| Isolamento entre usuários (documento de outro usuário responde `404`) | ✅ |
| Imagem Docker `scratch` (~12 MB) rodando no tvbox | ✅ |
| Acesso externo via Tailscale Funnel | ✅ |
| Testes automatizados (adapters, casos de uso e fluxo HTTP) | ✅ |
| Troca de senha e chave de recuperação (documentos continuam legíveis) — v0.3 | ✅ |
| Deduplicação por usuário (um blob por conteúdo idêntico) — v0.3 | ✅ |
| Roles user/admin, admin criado no warmup, cadastro por convite, cota por usuário, limite por IP — v0.2 | ✅ |
| CI/CD (GitHub Actions: testes, release, imagem GHCR, deploy no tvbox) | ✅ |
| Frontend React: [`filebox-frontend`](https://github.com/KauaMelchioretto/filebox-frontend) | ✅ |
| Conversão de arquivos entre formatos compatíveis | ⏳ |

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
| POST | `/v1/auth/login` | Retorna `access_token` (Bearer) |
| POST | `/v1/auth/recover` | Nova senha com a chave de recuperação; devolve uma nova chave e revoga as sessões |
| POST | `/v1/me/password` | Troca a senha (recifra só a chave do usuário); revoga as outras sessões |
| POST | `/v1/me/recovery-key` | Gera nova chave de recuperação (confirma a senha) |
| POST | `/v1/auth/logout` | Revoga o token |
| GET | `/v1/me` | Usuário e uso de armazenamento |
| GET / POST | `/v1/documents` | Lista / envia (corpo cru; `Content-Encoding` identity, gzip ou zstd) |
| GET / DELETE | `/v1/documents/{id}` | Metadados / exclui |
| GET | `/v1/documents/{id}/content` | Baixa o documento |
| POST | `/v1/documents/{id}/download-ticket` | Cria link de download de uso único |
| GET | `/v1/downloads/{ticket}` | Baixa pelo ticket (sem header de auth) |
| POST | `/v1/uploads` | Inicia upload retomável |
| GET / DELETE | `/v1/uploads/{id}` | Progresso / cancela |
| PUT | `/v1/uploads/{id}/chunks/{index}` | Envia uma parte |
| POST | `/v1/uploads/{id}/complete` | Finaliza e cria o documento |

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

* O container escuta só em `127.0.0.1:8081`; os dados ficam em `~/filebox/data` (dono uid `65532`).
* Para publicar com HTTPS na internet pelo container do Tailscale:
  `sudo docker exec vpn-tailscale tailscale funnel --bg 8081`
  (para desligar: `tailscale funnel --https=443 off`).
* O `Dockerfile` da raiz é multi-stage (compila e gera a imagem `scratch`), para uso em CI.

## CI/CD (GitHub Actions)

| Workflow | Quando | O que faz |
|---|---|---|
| [`ci.yml`](.github/workflows/ci.yml) | push na `main`, PR | gofmt, `go vet`, `go test -race` com cobertura, govulncheck, build arm64, lint do OpenAPI |
| [`release.yml`](.github/workflows/release.yml) | tag `vX.Y.Z` | binários linux arm64/amd64 + `SHA256SUMS` no GitHub Release; imagem `ghcr.io/kauamelchioretto/filebox-backend` (arm64/amd64) |
| [`deploy-tvbox.yml`](.github/workflows/deploy-tvbox.yml) | push na `main` (PR mergeado, exceto só docs) ou manual | entra na tailnet, copia o binário para o tvbox, reconstrói a imagem e espera o `/readyz` |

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

A conversão de documentos está planejada como uma nova funcionalidade da API e do frontend. O
objetivo é permitir que o usuário escolha um formato de saída compatível com o tipo do arquivo
original e receba uma cópia convertida sem substituir ou excluir o documento armazenado.

O escopo inicial inclui:

* seleção do formato de saída pelo cliente;
* validação da combinação entre formato de origem e formato solicitado;
* geração do arquivo convertido em processamento isolado;
* disponibilização da cópia convertida para download;
* preservação do documento original;
* resposta clara para formatos não suportados ou falhas de conversão.

Os formatos suportados, o contrato HTTP, o mecanismo de conversão e os limites de tamanho serão
definidos durante a implementação. Os detalhes iniciais estão acompanhados pela
[#4](https://github.com/KauaMelchioretto/filebox-backend/issues/4).

## Limitações conhecidas

* Reiniciar o container desloga todos (as chaves abertas só existem na memória) — intencional.
* Senha **e** chave de recuperação perdidas = documentos irrecuperáveis (por design).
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
- [ ] Conversão de arquivos entre formatos compatíveis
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
