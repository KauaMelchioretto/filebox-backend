CREATE TABLE users (
    id            TEXT PRIMARY KEY,
    nickname      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    wrapped_key   BLOB NOT NULL,
    created_at    INTEGER NOT NULL
);

CREATE TABLE documents (
    id              TEXT PRIMARY KEY,
    owner_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sealed_meta     BLOB NOT NULL,
    size            INTEGER NOT NULL,
    compressed_size INTEGER NOT NULL,
    stored_size     INTEGER NOT NULL,
    created_at      INTEGER NOT NULL
);

CREATE INDEX idx_documents_owner_created ON documents(owner_id, created_at);
