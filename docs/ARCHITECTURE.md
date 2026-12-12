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
* Changing a password only re-wraps the DEK (not implemented in v0.1). A forgotten password
  means the documents cannot be recovered — by design.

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
