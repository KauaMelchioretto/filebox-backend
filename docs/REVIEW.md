# Revisão Go do backend Filebox

Escopo: `cmd/filebox` e `internal/...`. Objetivo: corrigir bugs reais e riscos sem mudar o
contrato HTTP (`api/openapi.yaml`) nem o comportamento externo, exceto onde o comportamento
antigo era o próprio bug (documentado abaixo).

> **Nota sobre as skills:** as skills `golang-*` ficam em `.claude/skills` (não versionado), por
> isso não estavam no worktree isolado da revisão. As regras citadas seguem o conteúdo padrão
> dessas skills (golang-safety, golang-security, golang-concurrency etc.).
>
> **Verificação:** o lead rodou `gofmt`, `go vet ./...` e `go test ./...` (todos ok). O `-race` não
> rodou porque a máquina de desenvolvimento não tem `gcc` (CGO); rode-o em Linux/CI.

## Bugs (corrigidos)

### B1 — DEK da sessão compartilhado entre o store e as requisições (corrida + perda de dados)
- **Arquivos:** `internal/adapter/memstore/memstore.go` (`SessionStore.Get`),
  `internal/adapter/httpapi/handler.go` (middleware `auth`), `internal/app/ports.go`
  (contrato de `SessionStore.Get`), `internal/app/fakes_test.go`.
- **Skills:** golang-concurrency (não compartilhar memória mutável entre goroutines sem
  sincronização; dono único dos dados), golang-safety (aliasing de slices),
  golang-security (apagar o material secreto só quando ninguém mais o usa).
- **Problema:** `Get` devolvia `e.s`, cujo `DEK` é o mesmo slice guardado no store. `Delete`,
  `DeleteUser` e `Sweep` fazem `clear()` nesse slice enquanto outras requisições ainda o usam.
  Isso é uma corrida de dados (o `-race` acusa) e gera consequências graves:
  - `ChangePassword`/`RegenerateRecoveryKey` concorrente com um logout do mesmo token faz
    `Keys.Wrap(newPassword, <DEK zerado>)`; o CAS de credenciais passa e **todos os documentos
    do usuário ficam irrecuperáveis**.
  - Um upload em andamento quando o usuário troca a senha em outro dispositivo (que revoga as
    outras sessões) sela os metadados e o `dedup_key` com um DEK zerado. Depois disso
    `List` falha com `ErrCorrupt` para sempre.
- **Correção:** `Get` devolve uma cópia (`bytes.Clone`) que pertence a quem chamou. O
  middleware HTTP apaga a cópia ao fim da requisição (`defer clear(sess.DEK)`). Quem passa da
  requisição (upload retomável, ticket) já fazia a própria cópia. O contrato da porta foi
  documentado.
- **Testes:** `TestSessionDeleteWipesDEK` foi ajustado: o teste antigo afirmava o comportamento
  com bug (o slice devolvido era zerado). Novos: `TestSessionGetReturnsIndependentDEK` (com
  revogação concorrente, para o `-race`) e `httpapi.TestSessionSurvivesRequests`.

### B2 — `Commit` do blobstore podia falhar deixando o blob publicado (órfão em disco)
- **Arquivo:** `internal/adapter/blobstore/store.go`.
- **Skills:** golang-error-handling (um erro retornado não pode deixar efeitos parciais
  visíveis), golang-safety (manter as invariantes do contrato `app.BlobWriter`).
- **Problema:** se o `fsync` do diretório falhava depois do `rename`, `Commit` retornava erro
  com o estado já em `committed`. `DocumentService.upload` então não criava a linha no banco,
  e o `Abort` adiado virava no-op: o blob ficava em `blobs/` para sempre, sem referência.
- **Correção:** nessa falha o arquivo final é removido e o writer passa a `aborted`. O estado
  `committed` só é marcado após o `fsync`. Há um gancho de teste, `Store.syncDirFn`.
- **Teste:** `TestCommitDirSyncFailureUnpublishes`.

### B3 — Upload zstd contornava `MaxUploadBytes` (disco ilimitado via skippable frames)
- **Arquivo:** `internal/app/documents.go` (`storeZstd`, `zstdWireLimit`).
- **Skills:** golang-security (limitar toda entrada não confiável), golang-safety (overflow:
  o cálculo do limite satura em `math.MaxInt64`).
- **Problema:** no caminho zstd só os bytes **decodificados** eram medidos, mas os bytes do
  cliente são gravados como vieram. Frames *skippable* (decodificam para nada) permitiam gravar
  qualquer volume, limitado apenas por cota/espaço livre. A cota não é configurada por padrão
  em `main`.
- **Correção:** os bytes no fio passam a ser limitados a `limit + limit/256 + 1 MiB`
  (`ZSTD_compressBound` mais folga para cabeçalhos). Acima disso a resposta é
  `ErrPayloadTooLarge` (413, código já existente no contrato). Streams legítimos nunca chegam
  perto desse limite. Sem `MaxUploadBytes` (0) nada muda.
- **Testes:** `TestUploadZstdWireLimit` (inclui o caso positivo com um frame skippable pequeno)
  e `TestZstdWireLimit`.

### B4 — `FILEBOX_ARGON2_MEMORY_KIB` truncado silenciosamente para `uint32`
- **Arquivo:** `cmd/filebox/main.go` (`envUint32`).
- **Skills:** golang-safety (conversões numéricas com verificação de faixa),
  golang-security (parâmetros de KDF).
- **Problema:** `uint32(argonMem)` com `4294967296` virava `0`, que `Argon2Params.normalized`
  elevava a 8 KiB × threads. O resultado era um hash de senha fraquíssimo, sem nenhum aviso.
- **Correção:** um valor acima de `MaxUint32` agora é erro de configuração na inicialização.
- **Teste:** `cmd/filebox/main_test.go` (`TestEnvUint32`).

### B5 — Overflow em `expires_in_hours` ao criar convite
- **Arquivo:** `internal/adapter/httpapi/admin.go` (`hoursToDuration`).
- **Skills:** golang-safety (overflow de inteiros).
- **Problema:** `time.Duration(hours)*time.Hour` dá a volta; por exemplo `2^51 + 24` vira
  exatamente 24 h e passava na validação de 1–720 h (201 Created).
- **Correção:** a conversão satura, então a validação existente responde 400 `invalid_request`.
  A ordem das verificações foi mantida (403 para não-admin vem antes).
- **Teste:** `httpapi.TestCreateInviteHoursOverflow`.

### B6 — Migrações com versão duplicada eram aplicadas juntas
- **Arquivo:** `internal/adapter/sqlite/db.go` (`loadMigrations`).
- **Skills:** golang-database (migrações determinísticas), golang-modernize
  (`slices.SortFunc` + `cmp.Compare` no lugar de `sort.Slice`).
- **Problema:** `0002_a.sql` e `2_b.sql` têm a mesma versão: ambas eram aplicadas, em ordem
  indefinida, sob um único `user_version`.
- **Correção:** a duplicata vira erro. `loadMigrations` recebe um `fs.FS`, o que permite testar.
- **Teste:** `migrations_test.go`.

## Riscos (mitigados)

| # | Arquivo | Skill | Mudança |
|---|---------|-------|---------|
| R1 | `app/documents.go` `OpenTicket` | golang-security (zerar segredo após o uso) | A cópia do DEK do ticket é apagada depois de `open` (o `Sealer` deriva a chave antes de retornar; o contrato foi documentado em `ports.go`). Teste: `TestOpenTicketWipesItsDEK`. |
| R2 | `app/documents.go` `CreateTicket` | golang-security | A cópia do DEK é apagada se `Tickets.Create` falhar. |
| R3 | `app/uploads.go` `run` | golang-security | A cópia do DEK do pipeline retomável é apagada ao terminar. |
| R4 | `app/auth.go` `Login` | golang-security | O DEK é apagado se `Sessions.Create` falhar (o store não ficou dono). |
| R5 | `crypto/sealer.go` `docAEAD`, `crypto/keymanager.go` `kek` | golang-security | A chave derivada (HKDF/Argon2) é apagada depois de `newGCM`; o AES guarda a própria expansão. |

## Riscos (mantidos, com justificativa)

- **Mapa de falhas de login (`app/auth.go`)** — golang-safety (memória ilimitada): ao passar
  de 10 000 entradas só são podadas as ociosas. `Recover` com chave malformada registra falha
  sem custo de Argon2. O crescimento é limitado pelo rate limit de auth por IP e pelas
  expirações (15 min). Despejar entradas bloqueadas permitiria a um atacante zerar o lock-out
  de uma vítima. **Recomendação:** um teto rígido com despejo apenas de entradas não
  bloqueadas, e/ou contar `Recover` malformado só depois do rate limit.
- **`ratelimit.evictOldest` é O(n) sob mutex** quando o mapa está cheio (100 000 entradas).
  Com muitos /64 distintos, cada IP novo custa uma varredura. **Recomendação:** LRU com lista
  ligada.
- **Sem `ReadTimeout`/`WriteTimeout` no `http.Server`** (`cmd/filebox`) — golang-security:
  é intencional, porque uploads e downloads de GB a ~10 MB/s não cabem num timeout fixo. Já
  existe `ReadHeaderTimeout`. **Recomendação:** prazos por requisição via
  `http.ResponseController.SetReadDeadline` estendidos a cada chunk.
- **`crypto.Limiter.derive` espera vaga sem `context`** — golang-context: um login aguarda
  mesmo com o cliente desconectado. Mudar exige alterar as portas `PasswordHasher`/`KeyManager`
  (fora do escopo de diff pequeno).
- **Limite de documentos com corrida** (`checkDocumentLimit`): já documentado, ultrapassa no
  máximo o número de uploads em voo.
- **`fail` registra `context.Canceled` como erro 500** (cliente desconectou). É só ruído de
  log; o cliente não vê a resposta.
- **`healthcheck` usa `127.0.0.1`** mesmo se `FILEBOX_ADDR` fixar outro host. No Docker o
  padrão é `:8080`, então não afeta.
- **Mapa de sessões sem teto por usuário**: limitado pelo custo do Argon2 no login e pelo
  rate limit; as sessões expiram (ociosidade de 2 h).

## Consistência

- `domain.ParseEncoding`: o doc comment estava truncado e contraditório; foi reescrito. Doc
  comments adicionados nos blocos de constantes exportadas (`Encoding*`, `Role*`) e em
  `app.SystemClock.Now` (golang-documentation / golang-lint `revive:exported`).
- `app.AuthService.lockout`: `for range extra` (golang-modernize, range sobre int).
- Fronteiras de pacote conferidas: `domain` importa só a stdlib; `app` importa só `domain` e a
  stdlib; os adaptadores importam `app`/`domain`. Nenhuma violação.
- Erros: sentinelas sempre embrulhados com `%w` e testados com `errors.Is`/`errors.As`. As
  comparações diretas com `io.EOF` estão em implementações de `io.Reader`, onde o contrato
  garante `io.EOF` sem embrulho (golang-error-handling). Mantidas.
- SQL: todas as transações usam `defer tx.Rollback()`, todos os `rows` são fechados e
  `rows.Err()` é verificado (golang-database). Uma conexão só (`SetMaxOpenConns(1)`), e
  nenhuma query usa `db` dentro de uma transação aberta, então não há deadlock.

## Recomendações restantes

1. Rodar `go test -race ./...`: B1 foi encontrado por análise; o teste novo o reproduz sob `-race`.
2. Em `drainZstd`, falhar no primeiro byte excedente em vez de ler todo o lixo (hoje o
   volume já é limitado por B3).
3. Considerar um GC de blobs órfãos na inicialização (blobs sem linha), para cobrir quedas do
   processo entre `Commit` e `Docs.Create`.
