ALTER TABLE users ADD COLUMN recovery_wrapped_key BLOB NULL;

ALTER TABLE documents ADD COLUMN blob_id TEXT NOT NULL DEFAULT '';
UPDATE documents SET blob_id = id;
ALTER TABLE documents ADD COLUMN dedup_key BLOB NULL;

CREATE INDEX idx_documents_blob ON documents(blob_id);
CREATE INDEX idx_documents_owner_dedup ON documents(owner_id, dedup_key) WHERE dedup_key IS NOT NULL;
