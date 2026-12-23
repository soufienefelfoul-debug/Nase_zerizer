CREATE TABLE IF NOT EXISTS donors (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  phone TEXT NOT NULL,
  blood TEXT NOT NULL CHECK (blood IN ('A+','A-','B+','B-','AB+','AB-','O+','O-')),
  city TEXT NOT NULL,
  available INTEGER NOT NULL DEFAULT 0 CHECK (available IN (0,1)),
  consent INTEGER NOT NULL DEFAULT 1 CHECK (consent IN (0,1)),
  delete_token_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_donors_blood_city ON donors (blood, city);
CREATE INDEX IF NOT EXISTS idx_donors_available ON donors (available);