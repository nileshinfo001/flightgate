-- FlightGate trace schema v1.
-- Payloads are the bytes kept after redaction. Replay order is (session_id, seq).

CREATE TABLE schema_migrations (
  version    INTEGER PRIMARY KEY,
  name       TEXT NOT NULL,
  applied_at TEXT NOT NULL
);

CREATE TABLE sessions (
  id                     TEXT PRIMARY KEY,
  started_at             TEXT NOT NULL,
  ended_at               TEXT,
  transport              TEXT NOT NULL,
  client_name            TEXT,
  client_version         TEXT,
  server_name            TEXT,
  server_version         TEXT,
  protocol_version       TEXT,
  upstream_command       TEXT,
  upstream_args_redacted TEXT,
  policy_hash            TEXT NOT NULL,
  policy_path            TEXT,
  replay_fidelity        TEXT NOT NULL,
  flightgate_version     TEXT NOT NULL,
  exit_code              INTEGER,
  end_reason             TEXT
);

CREATE TABLE blobs (
  sha256   TEXT PRIMARY KEY,
  byte_len INTEGER NOT NULL,
  body     BLOB NOT NULL
);

CREATE TABLE events (
  id                  INTEGER PRIMARY KEY,
  session_id          TEXT NOT NULL REFERENCES sessions(id),
  seq                 INTEGER NOT NULL,
  ts                  TEXT NOT NULL,
  mono_ns             INTEGER NOT NULL,
  direction           TEXT NOT NULL,
  kind                TEXT NOT NULL,
  jsonrpc_id          TEXT,
  jsonrpc_id_type     TEXT,
  method              TEXT,
  tool_name           TEXT,
  resource_uri        TEXT,
  exchange_id         TEXT,
  parent_exchange_id  TEXT,
  progress_token      TEXT,
  payload_inline      TEXT,
  payload_blob_sha256 TEXT REFERENCES blobs(sha256),
  payload_bytes       INTEGER NOT NULL,
  payload_sha256      TEXT,
  fingerprint         TEXT,
  redaction_count     INTEGER NOT NULL DEFAULT 0,
  is_error            INTEGER NOT NULL DEFAULT 0,
  error_code          INTEGER,
  error_message       TEXT,
  decision            TEXT,
  decision_rule_id    TEXT,
  decision_reason     TEXT,
  UNIQUE (session_id, seq)
);

CREATE TABLE decisions (
  id              INTEGER PRIMARY KEY,
  session_id      TEXT NOT NULL,
  event_seq       INTEGER NOT NULL,
  exchange_id     TEXT,
  phase           TEXT NOT NULL,
  rule_id         TEXT,
  rule_source     TEXT NOT NULL,
  action          TEXT NOT NULL,
  severity        INTEGER NOT NULL,
  is_winner       INTEGER NOT NULL,
  applies_to_wire INTEGER NOT NULL,
  reason          TEXT NOT NULL,
  matched_path    TEXT,
  redactions_json TEXT,
  latency_us      INTEGER,
  FOREIGN KEY (session_id, event_seq) REFERENCES events(session_id, seq)
);

CREATE TABLE redactions (
  id          INTEGER PRIMARY KEY,
  session_id  TEXT NOT NULL,
  event_seq   INTEGER NOT NULL,
  exchange_id TEXT,
  json_path   TEXT NOT NULL,
  class       TEXT NOT NULL,
  replacement TEXT NOT NULL,
  source      TEXT NOT NULL,
  FOREIGN KEY (session_id, event_seq) REFERENCES events(session_id, seq)
);

CREATE TABLE approvals (
  id               TEXT PRIMARY KEY,
  session_id       TEXT NOT NULL REFERENCES sessions(id),
  exchange_id      TEXT NOT NULL,
  requested_at     TEXT NOT NULL,
  resolved_at      TEXT,
  resolution       TEXT,
  resolver         TEXT,
  rule_id          TEXT NOT NULL,
  prompt           TEXT NOT NULL,
  subject_redacted TEXT NOT NULL
);

CREATE INDEX idx_events_exchange ON events(exchange_id);
CREATE INDEX idx_events_method ON events(session_id, method);
CREATE INDEX idx_events_errors ON events(session_id, is_error) WHERE is_error = 1;
CREATE INDEX idx_events_tool ON events(session_id, tool_name) WHERE tool_name IS NOT NULL;
CREATE INDEX idx_decisions_session ON decisions(session_id, event_seq);
CREATE INDEX idx_redactions_event ON redactions(session_id, event_seq);
CREATE INDEX idx_sessions_started ON sessions(started_at);
