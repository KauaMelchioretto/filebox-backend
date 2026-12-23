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
  conversion           Go codecs and local Gotenberg client
  sqlite               UserRepository, DocumentRepository (modernc.org/sqlite, pure Go, WAL)
  blobstore            file-system BlobStore with atomic commit and free-space reporting
  memstore             in-memory SessionStore and TicketStore
  httpapi              net/http handlers implementing api/openapi.yaml
internal/config        environment configuration
```

Dependencies point inwards: adapters import `app` and `domain`; `app` imports only `domain`.

## Keys

* Per user, a random 32-byte **DEK** encrypts everything the user stores.
* `wrapped_key` = version `0x01` ‖ salt(16) ‖ nonce(12) ‖ AES-256-GCM(KEK, DEK, AAD=`filebox:dek:v1:` ‖ userID),
  where KEK = Argon2id(password, salt, configured params, 32 bytes).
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
* At startup all sessions are gone. Before serving requests, Filebox removes stale
  parts and unpublished blobs from interrupted running jobs, then marks pending jobs
  failed with `authorization_expired`. A fresh request requires a new login.
