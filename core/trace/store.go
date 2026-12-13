// Package trace appends redacted MCP sessions to a local SQLite database.
package trace

import (
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// InlinePayloadMax is the largest payload stored in the events table itself.
const InlinePayloadMax = 256 * 1024

//go:embed migrations/*.sql
var migrationFS embed.FS

// Store is one SQLite file. A proxy process uses a single connection.
type Store struct {
	db    *sql.DB
	mu    sync.Mutex
	seq   map[string]int
	start map[string]time.Time
}

// SessionStart is the identity recorded when a proxy run begins.
type SessionStart struct {
	Transport    string
	Command      string
	ArgsRedacted string
	PolicyHash   string
	PolicyPath   string
	Version      string
}

// Session is a row in sessions.
type Session struct {
	ID         string
	StartedAt  string
	EndedAt    string
	Transport  string
	ClientName string
	ServerName string
	PolicyHash string
	EndReason  string
}

// NewEvent is appended before the matching frame is forwarded.
type NewEvent struct {
	Direction        string
	Kind             string
	JSONRPCID        string
	JSONRPCIDType    string
	Method           string
	ToolName         string
	ResourceURI      string
	ExchangeID       string
	ParentExchangeID string
	ProgressToken    string
	Payload          []byte
	Fingerprint      string
	RedactionCount   int
	IsError          bool
	ErrorCode        *int
	ErrorMessage     string
	Decision         string
	DecisionRuleID   string
	DecisionReason   string
	Decisions        []DecisionRow
	Redactions       []RedactionRow
	Audit            *AuditRecord
}

// AuditRecord is the decision-time snapshot for one tool call.
type AuditRecord struct {
	ID               string
	SessionID        string
	EventSeq         int
	ExchangeID       string
	Timestamp        string
	ToolName         string
	RuleEvaluation   string
	PolicyHash       string
	PolicyFile       string
	Direction        string
	OriginalPayload  string
	RedactedPayload  string
	SentPayload      string
	AuditOnly        bool
	IsReplay         bool
	Decision         string
	RuleID           string
	RuleName         string
	MatchedCondition string
	Reason           string
	BlastRadiusJSON  string
}

// DecisionRow is one matching rule, or the default.
type DecisionRow struct {
	Phase          string
	RuleID         string
	RuleSource     string
	Action         string
	Severity       int
	Winner         bool
	AppliesToWire  bool
	Reason         string
	MatchedPath    string
	RedactionsJSON string
	LatencyUs      int64
}

// RedactionRow records a path that was replaced. It never stores the secret.
type RedactionRow struct {
	Path        string
	Class       string
	Replacement string
	Source      string
}

// Event is one stored frame, in replay order.
type Event struct {
	SessionID      string
	Seq            int
	Direction      string
	Kind           string
	Method         string
	ToolName       string
	Decision       string
	DecisionRuleID string
	DecisionReason string
	ExchangeID     string
	Fingerprint    string
	JSONRPCID      string
	Payload        []byte
	IsError        bool
	RedactionCount int
}

// Approval is a local gate waiting on `flightgate approve`.
type Approval struct {
	ID              string
	SessionID       string
	ExchangeID      string
	RuleID          string
	Prompt          string
	SubjectRedacted string
	Resolution      string
	Resolver        string
}

// Open creates the database file (mode 0600) and applies migrations.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	_ = f.Close()
	dsn := "file:" + path + "?mode=rwc"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := applyPragmas(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db, seq: map[string]int{}, start: map[string]time.Time{}}
	if err := s.Migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func applyPragmas(db *sql.DB) error {
	var mode string
	if err := db.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode); err != nil {
		return fmt.Errorf("journal_mode: %w", err)
	}
	if _, err := db.Exec("PRAGMA synchronous=NORMAL"); err != nil {
		return err
	}
	if _, err := db.Exec("PRAGMA foreign_keys=ON"); err != nil {
		return err
	}
	if _, err := db.Exec("PRAGMA busy_timeout=5000"); err != nil {
		return err
	}
	return nil
}

// Close releases the database.
func (s *Store) Close() error { return s.db.Close() }

// Migrate applies schema v1 and the audit_trace migration. A current database is left alone.
func (s *Store) Migrate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var v int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v < 1 {
		if err := s.applyMigration(1, "0001_init", "migrations/0001_init.sql"); err != nil {
			return err
		}
		v = 1
	}
	if v < 2 {
		if err := s.applyMigration(2, "0002_audit", "migrations/0002_audit.sql"); err != nil {
			return err
		}
		v = 2
	}
	if v < 3 {
		if err := s.applyMigration(3, "0003_blast", "migrations/0003_blast.sql"); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) applyMigration(version int, name, file string) error {
	sqlBytes, err := migrationFS.ReadFile(file)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for _, stmt := range splitSQL(string(sqlBytes)) {
		if _, err := tx.Exec(stmt); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %s: %w", name, err)
		}
	}
	if _, err := tx.Exec(
		`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
		version, name, now(),
	); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if _, err := s.db.Exec(fmt.Sprintf("PRAGMA user_version = %d", version)); err != nil {
		return err
	}
	return nil
}

func splitSQL(s string) []string {
	parts := strings.Split(s, ";")
	var out []string
	for _, p := range parts {
		stmt := strings.TrimSpace(p)
		if stmt == "" {
			continue
		}
		out = append(out, stmt)
	}
	return out
}

// StartSession inserts a session row and returns its id.
func (s *Store) StartSession(in SessionStart) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := NewID()
	_, err := s.db.Exec(`
		INSERT INTO sessions (
			id, started_at, transport, upstream_command, upstream_args_redacted,
			policy_hash, policy_path, replay_fidelity, flightgate_version
		) VALUES (?, ?, ?, ?, ?, ?, ?, 'wire', ?)`,
		id, now(), in.Transport, nullStr(in.Command), nullStr(in.ArgsRedacted),
		in.PolicyHash, nullStr(in.PolicyPath), in.Version,
	)
	if err != nil {
		return "", err
	}
	s.seq[id] = 0
	s.start[id] = time.Now()
	return id, nil
}

// UpdateHandshake fills names learned from the initialize exchange.
func (s *Store) UpdateHandshake(id, clientName, clientVersion, serverName, serverVersion, protocol string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		UPDATE sessions SET
			client_name = COALESCE(NULLIF(?, ''), client_name),
			client_version = COALESCE(NULLIF(?, ''), client_version),
			server_name = COALESCE(NULLIF(?, ''), server_name),
			server_version = COALESCE(NULLIF(?, ''), server_version),
			protocol_version = COALESCE(NULLIF(?, ''), protocol_version)
		WHERE id = ?`,
		clientName, clientVersion, serverName, serverVersion, protocol, id,
	)
	return err
}

// EndSession marks the proxy run finished.
func (s *Store) EndSession(id, reason string, exitCode *int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`UPDATE sessions SET ended_at = ?, end_reason = ?, exit_code = ? WHERE id = ?`,
		now(), nullStr(reason), nullInt(exitCode), id,
	)
	return err
}

// Append writes one event and its decision and redaction rows.
func (s *Store) Append(sessionID string, ev NewEvent) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seq[sessionID]; !ok {
		var max sql.NullInt64
		if err := s.db.QueryRow(`SELECT MAX(seq) FROM events WHERE session_id = ?`, sessionID).Scan(&max); err != nil {
			return 0, err
		}
		if max.Valid {
			s.seq[sessionID] = int(max.Int64)
		}
	}
	seq := s.seq[sessionID] + 1
	start := s.start[sessionID]
	if start.IsZero() {
		start = time.Now()
		s.start[sessionID] = start
	}
	mono := time.Since(start).Nanoseconds()
	sum := sha256.Sum256(ev.Payload)
	digest := hex.EncodeToString(sum[:])

	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	var inline any
	var blob any
	if len(ev.Payload) > InlinePayloadMax {
		if _, err := tx.Exec(
			`INSERT INTO blobs (sha256, byte_len, body) VALUES (?, ?, ?) ON CONFLICT(sha256) DO NOTHING`,
			digest, len(ev.Payload), ev.Payload,
		); err != nil {
			_ = tx.Rollback()
			return 0, err
		}
		blob = digest
	} else if len(ev.Payload) > 0 {
		inline = string(ev.Payload)
	}
	_, err = tx.Exec(`
		INSERT INTO events (
			session_id, seq, ts, mono_ns, direction, kind, jsonrpc_id, jsonrpc_id_type,
			method, tool_name, resource_uri, exchange_id, parent_exchange_id, progress_token,
			payload_inline, payload_blob_sha256, payload_bytes, payload_sha256, fingerprint,
			redaction_count, is_error, error_code, error_message, decision, decision_rule_id, decision_reason
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sessionID, seq, now(), mono, ev.Direction, ev.Kind,
		nullStr(ev.JSONRPCID), nullStr(ev.JSONRPCIDType),
		nullStr(ev.Method), nullStr(ev.ToolName), nullStr(ev.ResourceURI),
		nullStr(ev.ExchangeID), nullStr(ev.ParentExchangeID), nullStr(ev.ProgressToken),
		inline, blob, len(ev.Payload), digest, nullStr(ev.Fingerprint),
		ev.RedactionCount, boolInt(ev.IsError), nullInt(ev.ErrorCode), nullStr(ev.ErrorMessage),
		nullStr(ev.Decision), nullStr(ev.DecisionRuleID), nullStr(ev.DecisionReason),
	)
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	for _, d := range ev.Decisions {
		_, err := tx.Exec(`
			INSERT INTO decisions (
				session_id, event_seq, exchange_id, phase, rule_id, rule_source, action,
				severity, is_winner, applies_to_wire, reason, matched_path, redactions_json, latency_us
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			sessionID, seq, nullStr(ev.ExchangeID), d.Phase, nullStr(d.RuleID), d.RuleSource, d.Action,
			d.Severity, boolInt(d.Winner), boolInt(d.AppliesToWire), d.Reason,
			nullStr(d.MatchedPath), nullStr(d.RedactionsJSON), d.LatencyUs,
		)
		if err != nil {
			_ = tx.Rollback()
			return 0, err
		}
	}
	for _, r := range ev.Redactions {
		_, err := tx.Exec(`
			INSERT INTO redactions (
				session_id, event_seq, exchange_id, json_path, class, replacement, source
			) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			sessionID, seq, nullStr(ev.ExchangeID), r.Path, r.Class, r.Replacement, r.Source,
		)
		if err != nil {
			_ = tx.Rollback()
			return 0, err
		}
	}
	if ev.Audit != nil {
		a := *ev.Audit
		if a.ID == "" {
			a.ID = NewID()
		}
		if a.SessionID == "" {
			a.SessionID = sessionID
		}
		a.EventSeq = seq
		if a.Timestamp == "" {
			a.Timestamp = now()
		}
		if _, err := tx.Exec(`
			INSERT INTO audit_trace (
				id, session_id, event_seq, exchange_id, ts, tool_name, rule_evaluation,
				policy_hash, policy_file, direction, original_payload, redacted_payload,
				sent_payload, audit_only, is_replay, decision, rule_id, rule_name,
				matched_condition, reason, blast_radius_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.ID, a.SessionID, a.EventSeq, nullStr(a.ExchangeID), a.Timestamp, nullStr(a.ToolName),
			nullStr(a.RuleEvaluation), nullStr(a.PolicyHash), nullStr(a.PolicyFile), nullStr(a.Direction),
			nullStr(a.OriginalPayload), nullStr(a.RedactedPayload), nullStr(a.SentPayload),
			boolInt(a.AuditOnly), boolInt(a.IsReplay), nullStr(a.Decision), nullStr(a.RuleID),
			nullStr(a.RuleName), nullStr(a.MatchedCondition), nullStr(a.Reason), nullStr(a.BlastRadiusJSON),
		); err != nil {
			_ = tx.Rollback()
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.seq[sessionID] = seq
	return seq, nil
}

// ReplaceSession deletes any previous rows for id and inserts a fresh session.
func (s *Store) ReplaceSession(id string, in SessionStart) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for _, stmt := range []string{
		`DELETE FROM redactions WHERE session_id = ?`,
		`DELETE FROM decisions WHERE session_id = ?`,
		`DELETE FROM approvals WHERE session_id = ?`,
		`DELETE FROM audit_trace WHERE session_id = ?`,
		`DELETE FROM events WHERE session_id = ?`,
		`DELETE FROM sessions WHERE id = ?`,
	} {
		if _, err := tx.Exec(stmt, id); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	if _, err := tx.Exec(`
		INSERT INTO sessions (
			id, started_at, transport, upstream_command, upstream_args_redacted,
			policy_hash, policy_path, replay_fidelity, flightgate_version
		) VALUES (?, ?, ?, ?, ?, ?, ?, 'wire', ?)`,
		id, now(), in.Transport, nullStr(in.Command), nullStr(in.ArgsRedacted),
		in.PolicyHash, nullStr(in.PolicyPath), in.Version,
	); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.seq[id] = 0
	s.start[id] = time.Now()
	return nil
}

// Events returns the session log in seq order.
func (s *Store) Events(sessionID string) ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`
		SELECT e.seq, e.direction, e.kind, COALESCE(e.method, ''), COALESCE(e.tool_name, ''),
		       COALESCE(e.decision, ''), COALESCE(e.decision_rule_id, ''), COALESCE(e.decision_reason, ''),
		       COALESCE(e.exchange_id, ''), COALESCE(e.fingerprint, ''), COALESCE(e.jsonrpc_id, ''),
		       e.payload_inline, b.body, e.is_error, e.redaction_count
		FROM events e
		LEFT JOIN blobs b ON b.sha256 = e.payload_blob_sha256
		WHERE e.session_id = ?
		ORDER BY e.seq`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var ev Event
		var inline sql.NullString
		var blob []byte
		var isErr int
		if err := rows.Scan(
			&ev.Seq, &ev.Direction, &ev.Kind, &ev.Method, &ev.ToolName,
			&ev.Decision, &ev.DecisionRuleID, &ev.DecisionReason,
			&ev.ExchangeID, &ev.Fingerprint, &ev.JSONRPCID,
			&inline, &blob, &isErr, &ev.RedactionCount,
		); err != nil {
			return nil, err
		}
		ev.IsError = isErr == 1
		if inline.Valid {
			ev.Payload = []byte(inline.String)
		} else if blob != nil {
			ev.Payload = blob
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// Sessions lists recent sessions, newest first.
func (s *Store) Sessions(limit int) ([]Session, error) {
	if limit <= 0 {
		limit = 20
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`
		SELECT id, started_at, COALESCE(ended_at, ''), transport, COALESCE(client_name, ''),
		       COALESCE(server_name, ''), policy_hash, COALESCE(end_reason, '')
		FROM sessions ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		var sess Session
		if err := rows.Scan(&sess.ID, &sess.StartedAt, &sess.EndedAt, &sess.Transport, &sess.ClientName, &sess.ServerName, &sess.PolicyHash, &sess.EndReason); err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// CreateApproval inserts a pending approval and returns its id.
func (s *Store) CreateApproval(sessionID, exchangeID, ruleID, prompt, subject string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := NewID()
	_, err := s.db.Exec(`
		INSERT INTO approvals (
			id, session_id, exchange_id, requested_at, rule_id, prompt, subject_redacted
		) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, sessionID, exchangeID, now(), ruleID, prompt, subject,
	)
	if err != nil {
		return "", err
	}
	return id, nil
}

// ResolveApproval records a terminal decision if one is not already set.
func (s *Store) ResolveApproval(id, resolution, resolver string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`
		UPDATE approvals SET resolved_at = ?, resolution = ?, resolver = ?
		WHERE id = ? AND resolution IS NULL`,
		now(), resolution, resolver, id,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// GetApproval reads one approval row.
func (s *Store) GetApproval(id string) (Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var a Approval
	var resolution, resolver sql.NullString
	err := s.db.QueryRow(`
		SELECT id, session_id, exchange_id, rule_id, prompt, subject_redacted, resolution, resolver
		FROM approvals WHERE id = ?`, id).Scan(
		&a.ID, &a.SessionID, &a.ExchangeID, &a.RuleID, &a.Prompt, &a.SubjectRedacted, &resolution, &resolver,
	)
	if err != nil {
		return Approval{}, err
	}
	a.Resolution = resolution.String
	a.Resolver = resolver.String
	return a, nil
}

// ApprovalForExchange returns the newest approval for a call, if one exists.
func (s *Store) ApprovalForExchange(sessionID, exchangeID string) (Approval, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var a Approval
	var resolution, resolver sql.NullString
	err := s.db.QueryRow(`
		SELECT id, session_id, exchange_id, rule_id, prompt, subject_redacted, resolution, resolver
		FROM approvals WHERE session_id = ? AND exchange_id = ?
		ORDER BY requested_at DESC LIMIT 1`, sessionID, exchangeID).Scan(
		&a.ID, &a.SessionID, &a.ExchangeID, &a.RuleID, &a.Prompt, &a.SubjectRedacted, &resolution, &resolver,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Approval{}, false, nil
	}
	if err != nil {
		return Approval{}, false, err
	}
	a.Resolution = resolution.String
	a.Resolver = resolver.String
	return a, true, nil
}

const auditSelect = `
	SELECT id, session_id, event_seq, COALESCE(exchange_id, ''), ts, COALESCE(tool_name, ''),
	       COALESCE(rule_evaluation, ''), COALESCE(policy_hash, ''), COALESCE(policy_file, ''),
	       COALESCE(direction, ''), COALESCE(original_payload, ''), COALESCE(redacted_payload, ''),
	       COALESCE(sent_payload, ''), audit_only, is_replay, COALESCE(decision, ''),
	       COALESCE(rule_id, ''), COALESCE(rule_name, ''), COALESCE(matched_condition, ''),
	       COALESCE(reason, ''), COALESCE(blast_radius_json, '')
	FROM audit_trace`

func scanAudit(sc interface{ Scan(...any) error }) (AuditRecord, error) {
	var a AuditRecord
	var auditOnly, replay int
	err := sc.Scan(
		&a.ID, &a.SessionID, &a.EventSeq, &a.ExchangeID, &a.Timestamp, &a.ToolName,
		&a.RuleEvaluation, &a.PolicyHash, &a.PolicyFile, &a.Direction,
		&a.OriginalPayload, &a.RedactedPayload, &a.SentPayload,
		&auditOnly, &replay, &a.Decision, &a.RuleID, &a.RuleName, &a.MatchedCondition, &a.Reason,
		&a.BlastRadiusJSON,
	)
	a.AuditOnly = auditOnly == 1
	a.IsReplay = replay == 1
	return a, err
}

// FindAudits returns exact id, exchange id, or approval id matches.
// When exact is empty it returns prefix matches. prefix must not contain LIKE wildcards.
func (s *Store) FindAudits(exact, prefix string) ([]AuditRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if exact != "" {
		rows, err := s.db.Query(auditSelect+`
			WHERE id = ? OR exchange_id = ?
			   OR exchange_id IN (SELECT exchange_id FROM approvals WHERE id = ?)
			ORDER BY ts, event_seq`, exact, exact, exact)
		if err != nil {
			return nil, err
		}
		return collectAudits(rows)
	}
	like := prefix + "%"
	rows, err := s.db.Query(auditSelect+`
		WHERE id LIKE ? OR exchange_id LIKE ?
		   OR exchange_id IN (SELECT exchange_id FROM approvals WHERE id LIKE ?)
		ORDER BY ts, event_seq`, like, like, like)
	if err != nil {
		return nil, err
	}
	return collectAudits(rows)
}

// ServerName returns the MCP server name recorded for a session.
func (s *Store) ServerName(sessionID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var name sql.NullString
	err := s.db.QueryRow(`SELECT server_name FROM sessions WHERE id = ?`, sessionID).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return name.String, nil
}

// LatestAudit returns the newest tool-call row. denied limits the result to deny.
func (s *Store) LatestAudit(denied bool) (AuditRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := auditSelect + ` WHERE direction = 'request'`
	if denied {
		q += ` AND lower(decision) = 'deny'`
	}
	q += ` ORDER BY ts DESC, event_seq DESC LIMIT 1`
	row := s.db.QueryRow(q)
	a, err := scanAudit(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditRecord{}, false, nil
	}
	if err != nil {
		return AuditRecord{}, false, err
	}
	return a, true, nil
}

// RecentAudits lists newest tool calls.
func (s *Store) RecentAudits(limit int) ([]AuditRecord, error) {
	if limit <= 0 {
		limit = 5
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(auditSelect+` ORDER BY ts DESC, event_seq DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	return collectAudits(rows)
}

// LastAudits returns the newest N request rows, oldest first.
func (s *Store) LastAudits(n int) ([]AuditRecord, error) {
	if n <= 0 {
		n = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(auditSelect+`
		WHERE direction = 'request'
		ORDER BY ts DESC, event_seq DESC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	list, err := collectAudits(rows)
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	return list, nil
}

func collectAudits(rows *sql.Rows) ([]AuditRecord, error) {
	defer rows.Close()
	var out []AuditRecord
	for rows.Next() {
		a, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// EventFilter narrows a trace listing.
type EventFilter struct {
	SessionID string
	Tool      string
	Decision  string
	Limit     int
}

// SearchEvents lists events matching the filter, newest session first then seq.
func (s *Store) SearchEvents(f EventFilter) ([]Event, error) {
	if f.Limit <= 0 {
		f.Limit = 200
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q := `
		SELECT e.session_id, e.seq, e.direction, e.kind, COALESCE(e.method, ''), COALESCE(e.tool_name, ''),
		       COALESCE(e.decision, ''), COALESCE(e.decision_rule_id, ''), COALESCE(e.decision_reason, ''),
		       COALESCE(e.exchange_id, ''), COALESCE(e.fingerprint, ''), COALESCE(e.jsonrpc_id, ''),
		       e.payload_inline, b.body, e.is_error, e.redaction_count
		FROM events e
		LEFT JOIN blobs b ON b.sha256 = e.payload_blob_sha256
		WHERE 1 = 1`
	var args []any
	if f.SessionID != "" {
		q += ` AND e.session_id = ?`
		args = append(args, f.SessionID)
	}
	if f.Tool != "" {
		q += ` AND e.tool_name = ?`
		args = append(args, f.Tool)
	}
	if f.Decision != "" {
		q += ` AND lower(e.decision) = lower(?)`
		args = append(args, f.Decision)
	}
	q += ` ORDER BY e.ts DESC, e.seq DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var ev Event
		var inline sql.NullString
		var blob []byte
		var isErr int
		if err := rows.Scan(
			&ev.SessionID, &ev.Seq, &ev.Direction, &ev.Kind, &ev.Method, &ev.ToolName,
			&ev.Decision, &ev.DecisionRuleID, &ev.DecisionReason,
			&ev.ExchangeID, &ev.Fingerprint, &ev.JSONRPCID,
			&inline, &blob, &isErr, &ev.RedactionCount,
		); err != nil {
			return nil, err
		}
		ev.IsError = isErr == 1
		if inline.Valid {
			ev.Payload = []byte(inline.String)
		} else if blob != nil {
			ev.Payload = blob
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullInt(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
