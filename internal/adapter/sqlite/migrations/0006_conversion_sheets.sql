ALTER TABLE conversions ADD COLUMN sheet INTEGER CHECK (sheet >= 0);
ALTER TABLE conversions ADD COLUMN warnings TEXT NOT NULL DEFAULT '';
