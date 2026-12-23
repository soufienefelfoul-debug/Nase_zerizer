CREATE TABLE IF NOT EXISTS contact_requests (
  id TEXT PRIMARY KEY,
  donor_id TEXT NOT NULL,
  requester_name TEXT NOT NULL,
  requester_phone TEXT NOT NULL,
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (donor_id) REFERENCES donors(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_contact_requests_donor_created ON contact_requests (donor_id, created_at);
