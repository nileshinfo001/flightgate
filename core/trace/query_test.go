package trace

import (
	"path/filepath"
	"testing"
)

func TestSearchFiltersPrefixAndSuggestion(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "flightgate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	alpha, err := st.StartSession(SessionStart{Transport: "stdio", PolicyHash: "a", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	beta, err := st.StartSession(SessionStart{Transport: "stdio", PolicyHash: "b", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateHandshake(alpha, "cursor", "1", "filesystem", "2", "2025-06-18"); err != nil {
		t.Fatal(err)
	}
	code := 0
	if err := st.EndSession(alpha, "client_close", &code); err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		session string
		id      string
		tool    string
		dec     string
	}{
		{alpha, "abcd1111", "delete_file", "deny"},
		{alpha, "abcd2222", "read_file", "allow"},
		{alpha, "uniq1234zzzz", "git_push", "approve"},
		{beta, "beta0001", "delete_file", "deny"},
		{alpha, "mail0001", "send_email", "redact"},
	}
	for _, row := range rows {
		payload := []byte(`{"jsonrpc":"2.0","id":"` + row.id + `","method":"tools/call"}`)
		if _, err := st.Append(row.session, NewEvent{
			Direction: "c2s", Kind: "request", Method: "tools/call", ToolName: row.tool,
			JSONRPCID: row.id, Decision: row.dec, Payload: payload,
			Decisions: []DecisionRow{{
				Phase: "request", RuleSource: "user", Action: row.dec, Severity: 10, Winner: true, Reason: row.dec,
			}},
			Redactions: []RedactionRow{{Path: "$.arguments.token", Class: "custom", Replacement: "***", Source: "rule:test"}},
			Audit: &AuditRecord{
				ID: row.id, ExchangeID: "ex-" + row.id, ToolName: row.tool, Direction: "request",
				Decision: row.dec, OriginalPayload: string(payload), RedactedPayload: string(payload),
				SentPayload: string(payload), RuleEvaluation: `{"rules":[{"rule_id":"r","matched":true,"decision":"` + row.dec + `","short_circuited":false}]}`,
			},
		}); err != nil {
			t.Fatal(err)
		}
	}

	denyDeletes, err := st.SearchEvents(EventFilter{SessionID: alpha, Tool: "delete_file", Decision: "DENY"})
	if err != nil || len(denyDeletes) != 1 || denyDeletes[0].ToolName != "delete_file" || denyDeletes[0].Decision != "deny" {
		t.Fatalf("delete filter %+v err %v", denyDeletes, err)
	}
	allows, err := st.SearchEvents(EventFilter{SessionID: alpha, Decision: "allow"})
	if err != nil || len(allows) != 1 || allows[0].ToolName != "read_file" {
		t.Fatalf("allow filter %+v err %v", allows, err)
	}
	for _, ev := range allows {
		if ev.SessionID != alpha || ev.ToolName == "delete_file" {
			t.Fatalf("allow filter leaked %+v", ev)
		}
	}
	other, err := st.SearchEvents(EventFilter{SessionID: beta, Tool: "send_email"})
	if err != nil || len(other) != 0 {
		t.Fatalf("beta mail %+v err %v", other, err)
	}
	pushes, err := st.SearchEvents(EventFilter{Tool: "git_push", Decision: "APPROVE"})
	if err != nil || len(pushes) != 1 || pushes[0].JSONRPCID != "uniq1234zzzz" {
		t.Fatalf("push %+v err %v", pushes, err)
	}

	one, err := st.FindAudits("uniq1234zzzz", "")
	if err != nil || len(one) != 1 || one[0].ToolName != "git_push" {
		t.Fatalf("exact %+v err %v", one, err)
	}
	prefix, err := st.FindAudits("", "uniq1234")
	if err != nil || len(prefix) != 1 || prefix[0].ID != "uniq1234zzzz" {
		t.Fatalf("prefix %+v err %v", prefix, err)
	}
	amb, err := st.FindAudits("", "abcd")
	if err != nil || len(amb) != 2 {
		t.Fatalf("ambiguous %+v err %v", amb, err)
	}
	ids := map[string]bool{}
	for _, row := range amb {
		ids[row.ID] = true
	}
	if !ids["abcd1111"] || !ids["abcd2222"] {
		t.Fatalf("ambiguous ids %+v", amb)
	}
	missing, err := st.FindAudits("no-such-call", "")
	if err != nil || len(missing) != 0 {
		t.Fatalf("missing %+v err %v", missing, err)
	}
	hint, err := st.RecentAudits(1)
	if err != nil || len(hint) != 1 || hint[0].ID == "" {
		t.Fatalf("suggestion candidate %+v err %v", hint, err)
	}
	last, err := st.LastAudits(2)
	if err != nil || len(last) != 2 {
		t.Fatalf("last %+v err %v", last, err)
	}
	if last[0].EventSeq > last[1].EventSeq && last[0].SessionID == last[1].SessionID {
		t.Fatalf("last audits not oldest-first %+v", last)
	}
	latest, ok, err := st.LatestAudit(true)
	if err != nil || !ok || latest.Decision != "deny" {
		t.Fatalf("latest deny %+v %v err %v", latest, ok, err)
	}
	sessions, err := st.Sessions(0)
	if err != nil || len(sessions) < 2 {
		t.Fatalf("sessions %+v err %v", sessions, err)
	}
	var ended bool
	for _, sess := range sessions {
		if sess.ID == alpha && sess.ClientName == "cursor" && sess.ServerName == "filesystem" && sess.EndReason == "client_close" {
			ended = true
		}
	}
	if !ended {
		t.Fatalf("handshake missing %+v", sessions)
	}
	appr, ok, err := st.ApprovalForExchange(alpha, "missing")
	if err != nil || ok || appr.ID != "" {
		t.Fatalf("approval %+v %v %v", appr, ok, err)
	}
}
