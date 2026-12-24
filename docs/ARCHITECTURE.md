# Filebox backend — architecture

Filebox stores documents per user, compressed and encrypted, on a low-end ARM TV box
(Cortex-A53 4×1.2 GHz, 874 MB RAM, ~4 GB free eMMC, 100 Mbit/s Ethernet).
Measured on the box: network ~9–11 MB/s, zstd level 6 ~57 MB/s, AES-256-GCM ~500 MB/s,
eMMC read 135 MB/s. **The network is the bottleneck**, so the design favours clients that
compress before sending, and serving the stored zstd stream as is.

## Layers (clean / hexagonal, adapted to file streams)

```
cmd/filebox            wiring: config -> adapters -> use cases -> HTTP server
internal/domain        entities, validation, sentinel errors (stdlib only)
internal/app           use cases + ports (interfaces); streams, never whole files in memory
internal/adapter/
  crypto               Argon2id password hashing, DEK wrapping, STREAM sealing, metadata sealing
  compress             zstd / gzip (github.com/klauspost/compress)
  totp                 RFC 6238 authenticator profile (github.com/pquerna/otp)
  conversion           Go codecs and local Gotenberg client
  sqlite               users, documents, factors, accounts, audit (modernc.org/sqlite, pure Go, WAL)
  blobstore            file-system BlobStore with atomic commit and free-space reporting
  memstore             in-memory sessions, tickets, login challenges and pending enrollments
  ratelimit            per-IP limits, with separate classes for passwords and second factors
  httpapi              net/http handlers implementing api/openapi.yaml
```

Dependencies point inwards: adapters import `app` and `domain`; `app` imports only `domain`.

## Keys

* Per user, a random 32-byte **DEK** encrypts everything the user stores.
* `wrapped_key` = version `0x01` ‖ salt(16) ‖ nonce(12) ‖ AES-256-GCM(KEK, DEK, AAD=`filebox:dek:v1:` ‖ userID),
  where KEK = Argon2id(password, salt, configured params, 32 bytes).
* In the database both wrapped keys of an account that is inactive, has a second factor or must enroll
  start with an extra byte `0x05`. The repository removes it on reading. Releases before schema 5, which
  know nothing of those states, refuse the unknown version, so a rollback cannot open these accounts.
* The password hash used for login is a separate Argon2id PHC string with its own salt.
* At login the DEK is unwrapped and kept **only in memory** in the session. A process restart
  logs everybody out; nobody can read stored documents without a password.
* Changing a password (`POST /v1/me/password`) only re-wraps the DEK; documents are never
  re-encrypted. Hash and wrapped key change in one compare-and-swap update; other sessions are revoked.
* **Recovery key** (v0.3): 32 random bytes, base32 in groups of 8. At registration the same DEK
  is also wrapped with it (`recovery_wrapped_key`, same format and AAD as `wrapped_key`); the key
  itself is shown once and never stored or logged. `POST /v1/auth/recover` unwraps the DEK with
  it, sets the new password and rotates the recovery key atomically, and revokes all sessions;
  failures count in the per-nickname lock-out. Without password and recovery key the documents
  cannot be recovered — by design.

## Account state (v0.5)

Three independent things describe an account: its **state** (`active`, `inactive`, `deleting`), the
**policy** (`mfa_required_at_signup`, fixed when the row is inserted) and its confirmed **factor**.

* Every authenticated request reads the state and the role from SQLite. The in-memory session alone is
  never enough. A trigger also refuses new documents of an owner that is not active, so an upload or a
  conversion that was already running cannot publish.
* `AccountLocks` serialises credential and state changes of one account. Password hashing happens
  outside the lock; the user is read again under it and the operation is refused if anything changed.
  The state changes first, then `Revoker` ends sessions, challenges, tickets and uploads.
* A valid password of an inactive account answers `account_inactive`; a wrong one never reveals the state.

## Second factor (v0.5)

After a valid password one function decides the next step, for every kind of login:

```
account not active                                -> account_inactive
confirmed factor                                  -> mfa_required
required at signup, or admin with REQUIRE_ADMIN   -> enrollment_required
otherwise                                         -> authenticated
```

* TOTP uses SHA-1, six digits, 30 s and a 160-bit secret. One interval on each side is accepted, but only
  later than the last accepted one, which SQLite advances conditionally: a code works once, even across
  concurrent requests or a restart. The activation code counts as used.
* The secret is sealed with AES-256-GCM under a versioned **server key** kept outside the database, with
  user and factor ids in the AAD. The highest version seals; start-up reseals the older ones. Without the
  right key the login answers `mfa_unavailable` and never falls back to the password.
* The ten recovery codes hold 80 random bits each; only their SHA-256 is stored, with the time of use.
* Challenges are opaque, single-use and in memory (5 min to verify, 10 min to enroll, 5 attempts, 3 per
  account, 1,000 in total). They carry the DEK the password opened and are never accepted as a Bearer
  token. A pending enrollment also lives only in memory, so an old factor stays valid until the new one is
  confirmed. Wrong codes lock the account on their own counter, which only an accepted factor resets.
* Activating or replacing a factor revokes everything and issues one new session. Recovering the password
  keeps the factor. The factor does not take part in the encryption of documents.
* The signup cutoff is a row in `mfa_policy`, written once. A trigger applies it in the insert of the user,
  so neither an old invite nor a race with the cutoff escapes it.

A binary older than schema 5 ignores all of this and accepts the password alone. See
[OPERACAO.md](OPERACAO.md#reversão) before going back.

## Administration (v0.5)

* `AdminAuthorizer` is the only access decision: active admin, current role, and the factor the policy
  demands. Deactivating and deleting also need an authentication from the last five minutes.
* The administrator sees ids, sizes and dates. Names, types and hashes are sealed with the owner's DEK and
  there is no master key.
* The last active admin is protected in the same SQL statement that changes the state, so two concurrent
  requests cannot remove both. The administrator named in the environment cannot be deactivated or deleted,
  and start-up neither reactivates nor recreates an account.
* `admin_audit` stores ids, stable codes, UTC time and the request id, in the same transaction as the change.

**Deleting an account takes two steps**, because SQLite and the disk cannot commit together:

1. One transaction sets `deleting`, wipes the credentials and wrapped keys, removes factor, documents and
   conversions, revokes unused invites and queues the blobs in `pending_blobs`. Access is over: the API
   answers 202.
2. `Cleaner` deletes the queued files at start-up, on demand and every minute. A blob leaves the queue only
   after its file is gone; a failure moves it to the end. Repeating any step is harmless. The user row
   disappears only when nothing is queued, and from then on `GET` answers 404.

Deleting a document queues its blob only with the last reference.

## Deduplication (v0.3)

* `dedup_key = HMAC-SHA256(HKDF-SHA256(DEK, info="filebox:dedup:v1"), SHA-256(original))`: per user,
  and the database never holds a plaintext content hash.
* An upload still streams into a new blob; at the end, if a document of the same owner has the same
  `dedup_key`, the new blob is aborted and the row points to the existing `blob_id` (inserted only
  while that blob is still referenced, in the same statement).
* The stream key derives from `blob_id` (= id of the document that wrote it; old rows: `blob_id = id`);
  metadata stays sealed per document id. Delete removes the row and checks remaining references in
  one transaction; the blob is deleted only when none remain. Usage counts each blob once.

## Stored document format (`.fbx` blob)

Per-document key `K = HKDF-SHA256(ikm=DEK, salt=nil, info="filebox:doc:v1:" ‖ docID)`, 32 bytes.

```
header  : "FBX1" (4) ‖ nonce_prefix (7 random bytes)
frame*  : flag (1: 0x00 = more, 0x01 = last) ‖ ct_len (uint32 BE) ‖ ciphertext‖tag
nonce_i : nonce_prefix (7) ‖ uint32 BE counter i (4) ‖ flag (1)
AAD     : "FBX1" ‖ docID
```

* Plaintext frames are 64 KiB except the last, which may be shorter or empty.
* Exactly one last frame; data after it, a missing last frame, reordering or any bit flip
  fails with `domain.ErrCorrupt`.
* The plaintext is always a zstd stream.

Metadata (`name`, `mime_type`, `sha256`) is JSON sealed with AES-256-GCM under `K`:
`nonce(12) ‖ ciphertext‖tag`, AAD = `filebox:meta:v1:` ‖ docID.

## Upload paths

| Client sends | Server does |
| --- | --- |
| `identity` | hash + count original → zstd → seal → blob |
| `gzip` | gunzip → hash + count → zstd → seal → blob |
| `zstd` | stores the client's zstd bytes as is; decodes them in parallel to hash, count and validate |

Resumable uploads (`/v1/uploads`) feed the same pipeline through an `io.Pipe`, one chunk at a time.

## Download paths

`Accept-Encoding: zstd` → open blob → unseal → send stored zstd (`Content-Encoding: zstd`).
Otherwise → unseal → zstd decode → original bytes.

## Disk safety

* Blobs are written to `tmp/<id>.part`, fsynced and renamed into `blobs/ab/cd/<id>.fbx`; the
  database row is created only after the rename, so listings never show half-written files.
* Uploads are refused, or aborted mid-way, when free space would fall below `MinFreeBytes`.
* Optional per-user quota on stored bytes.

## Asynchronous conversion

The [TX9 P281](https://github.com/rbeninca/tvbox/blob/main/docs/hardware.md) has 1 GB RAM.
The [conversion API](../api/openapi.yaml) uses one worker in the API process. A bounded
in-memory channel holds up to eight outstanding jobs including the active job. SQLite
stores the state, owner, source ID, target extension, timestamps and failure code. The
extension is visible in the job history. A sweep removes completed jobs after 24 hours.

* A request reserves capacity, persists a queued job and dispatches it with a lookup
  bound to the session's in-memory token hash. The lookup never refreshes idle time.
  It is valid for two minutes from submission. The worker checks it before opening
  the original and again before publishing. Logout or revocation prevents publication.
* Only a conditional transition from queued to running starts work. A job ID doubles
  as the new document ID. Repeated delivery of that job has no effect. A separate POST
  explicitly requests a new copy. One Filebox instance owns each data directory.
* The worker reads a bounded source through the normal authenticated download path.
  Go codecs run in a fresh child of the same binary with one Go scheduler thread,
  a 64 MiB soft memory limit, no inherited application environment and a 60 s deadline.
  Only the source format and bytes go to the child. The optional
  [LibreOffice service](../deploy/docker-compose.office.yml) receives a DOCX via
  [multipart HTTP](https://gotenberg.dev/docs/libreoffice/convert) on an internal network.
  It runs with a read-only root filesystem, memory-backed scratch space and
  [outbound restrictions](https://gotenberg.dev/docs/configuration).
  If the DOCX embeds objects, a codec child first replaces OLE screenshots with PNG
  in the copy that is sent. If that step fails, takes over 30 s or meets markup past
  its limits, the original is sent.
* Output flows through a bounded pipe into the existing quota, compression, sealing
  and deduplication pipeline. An encoder error fails the pipe even after partial writes.
  SQLite checks the source and quotas and commits the document and success together.
  Deleting either document later follows normal blob reference counting.
* An XLSX exports one visible worksheet, chosen by its position in the workbook (`conversions.sheet`). The
  parser streams the XML twice, first for the dimensions and then for the values, without temporary files or
  evaluating formulas. The worksheet name is private metadata: it may be part of the sealed document name but
  never reaches the database in clear, the log or the arguments of the child process. The output rules are in
  the [README](../README.md#xlsx-para-csv).
* At startup all sessions are gone. Before serving requests, Filebox removes stale
  parts and unpublished blobs from interrupted running jobs, then marks pending jobs
  failed with `authorization_expired`. A fresh request requires a new login.
