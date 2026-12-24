ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'inactive', 'deleting'));
ALTER TABLE users ADD COLUMN mfa_required_at_signup INTEGER NOT NULL DEFAULT 0
    CHECK (mfa_required_at_signup IN (0, 1));
ALTER TABLE users ADD COLUMN mfa_remind_after INTEGER;

CREATE TABLE mfa_factors (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    sealed_secret BLOB NOT NULL,
    key_version   INTEGER NOT NULL CHECK (key_version > 0),
    confirmed_at  INTEGER NOT NULL,
    last_step     INTEGER NOT NULL
);

CREATE TABLE mfa_recovery_codes (
    factor_id   TEXT NOT NULL REFERENCES mfa_factors(id) ON DELETE CASCADE,
    code_hash   BLOB NOT NULL,
    consumed_at INTEGER,
    PRIMARY KEY (factor_id, code_hash)
) WITHOUT ROWID;

CREATE TABLE mfa_policy (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    signup_cutoff INTEGER NOT NULL
);

-- The policy takes effect at insertion, even for an older invite or registration request.
CREATE TRIGGER users_signup_cutoff AFTER INSERT ON users
WHEN NEW.mfa_required_at_signup = 0 AND EXISTS (SELECT 1 FROM mfa_policy)
BEGIN
    UPDATE users SET mfa_required_at_signup = 1 WHERE id = NEW.id;
END;

-- Both uploads and conversions must recheck the owner at publication.
CREATE TRIGGER documents_active_owner BEFORE INSERT ON documents
WHEN EXISTS (SELECT 1 FROM users WHERE id = NEW.owner_id AND status <> 'active')
BEGIN
    SELECT RAISE(ABORT, 'account_inactive');
END;

CREATE TABLE pending_blobs (
    position     INTEGER PRIMARY KEY,
    blob_id      TEXT NOT NULL UNIQUE,
    owner_id     TEXT NOT NULL REFERENCES users(id),
    postponed_at INTEGER
);
CREATE INDEX idx_pending_blobs_owner ON pending_blobs(owner_id);

-- Audit records outlive both the actor and the target.
CREATE TABLE admin_audit (
    id                 TEXT PRIMARY KEY,
    at                 INTEGER NOT NULL,
    actor_id           TEXT NOT NULL,
    target_user_id     TEXT NOT NULL,
    target_document_id TEXT NOT NULL,
    action             TEXT NOT NULL,
    result             TEXT NOT NULL,
    correlation_id     TEXT NOT NULL
);
