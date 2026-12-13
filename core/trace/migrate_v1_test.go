package trace

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestLegacyV1DatabaseGainsAuditColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	raw, err := os.ReadFile(filepath.Join("migrations", "0001_init.sql"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=rwc")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys=ON"); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range splitSQL(string(raw)) {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("PRAGMA user_version = 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		INSERT INTO sessions (
			id, started_at, transport, policy_hash, replay_fidelity, flightgate_version
		) VALUES ('legacy-session', '2026-01-01T00:00:00Z', 'stdio', 'legacy-hash', 'wire', '0.1.0')`); err != nil {
		t.Fatal(err)
	}
	payload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"kept"}}}`
	if _, err := db.Exec(`
		INSERT INTO events (
			session_id, seq, ts, mono_ns, direction, kind, method, tool_name,
			payload_inline, payload_bytes, decision, decision_rule_id
		) VALUES ('legacy-session', 1, '2026-01-01T00:00:01Z', 1, 'c2s', 'request', 'tools/call', 'echo', ?, ?, 'allow', 'allow-echo')`,
		payload, len(payload)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var version int
	if err := st.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 3 {
		t.Fatalf("user_version %d", version)
	}
	events, err := st.Events("legacy-session")
	if err != nil || len(events) != 1 || string(events[0].Payload) != payload || events[0].Decision != "allow" || events[0].ToolName != "echo" {
		t.Fatalf("legacy events %+v err %v", events, err)
	}
	cols := map[string]bool{}
	rows, err := st.db.Query("PRAGMA table_info(audit_trace)")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		cols[name] = true
	}
	for _, name := range []string{
		"rule_evaluation", "policy_hash", "policy_file", "direction",
		"original_payload", "redacted_payload", "sent_payload", "audit_only", "is_replay",
		"blast_radius_json",
	} {
		if !cols[name] {
			t.Fatalf("missing column %s in %v", name, cols)
		}
	}
	if _, err := st.Append("legacy-session", NewEvent{
		Direction: "c2s", Kind: "request", Method: "tools/call", ToolName: "echo",
		Decision: "deny", Payload: []byte(payload),
		Audit: &AuditRecord{
			ID: "legacy-audit", ToolName: "echo", Direction: "request", Decision: "deny",
			RuleEvaluation: `{"rules":[{"rule_id":"deny-shell","matched":true,"decision":"deny","short_circuited":false}]}`,
			PolicyHash:     "new-hash", PolicyFile: "policy.yaml",
			OriginalPayload: payload, RedactedPayload: payload, SentPayload: "",
			AuditOnly: true, IsReplay: true, RuleID: "deny-shell",
		},
	}); err != nil {
		t.Fatal(err)
	}
	found, err := st.FindAudits("legacy-audit", "")
	if err != nil || len(found) != 1 || !found[0].AuditOnly || !found[0].IsReplay || found[0].PolicyHash != "new-hash" || found[0].SentPayload != "" {
		t.Fatalf("audit %+v err %v", found, err)
	}
	events, err = st.Events("legacy-session")
	if err != nil || len(events) != 2 || string(events[0].Payload) != payload {
		t.Fatalf("events after migration %+v err %v", events, err)
	}
}
