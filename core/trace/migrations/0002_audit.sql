-- Audit snapshots recorded at decision time. Existing event rows stay valid.

CREATE TABLE audit_trace (
  id                TEXT PRIMARY KEY,
  session_id        TEXT NOT NULL,
  event_seq         INTEGER NOT NULL,
  exchange_id       TEXT,
  ts                TEXT NOT NULL,
  tool_name         TEXT,
  rule_evaluation   TEXT,
  policy_hash       TEXT,
  policy_file       TEXT,
  direction         TEXT,
  original_payload  TEXT,
  redacted_payload  TEXT,
  sent_payload      TEXT,
  audit_only        INTEGER NOT NULL DEFAULT 0,
  is_replay         INTEGER NOT NULL DEFAULT 0,
  decision          TEXT,
  rule_id           TEXT,
  rule_name         TEXT,
  matched_condition TEXT,
  reason            TEXT
);

CREATE INDEX idx_audit_session ON audit_trace(session_id, event_seq);
CREATE INDEX idx_audit_exchange ON audit_trace(exchange_id);
CREATE INDEX idx_audit_decision ON audit_trace(decision);
