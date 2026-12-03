package explain

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nileshmishra/flightgate/core/policy"
	"github.com/nileshmishra/flightgate/core/trace"
)

func TestExplainDecisionsPrefixAndJSON(t *testing.T) {
	st := openStore(t)
	if err := st.ReplaceSession("sess", trace.SessionStart{Transport: "stdio", PolicyHash: "abc", PolicyPath: "missing.yaml", Version: "test"}); err != nil {
		t.Fatal(err)
	}
	rows := []trace.AuditRecord{
		{ID: "allow0001", ToolName: "echo", Decision: "allow", RuleID: "allow-echo", RuleName: "Allow echo", Reason: "safe", MatchedCondition: "tool echo", Direction: "request", OriginalPayload: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`, RedactedPayload: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`, SentPayload: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`, RuleEvaluation: `{"rules":[{"rule_id":"allow-echo","rule_name":"Allow echo","matched":true,"decision":"allow","reason":"safe","short_circuited":false}]}`},
		{ID: "deny00002", ToolName: "shell", Decision: "deny", RuleID: "deny-shell", RuleName: "No shell", Reason: "blocked", MatchedCondition: "tool shell", Direction: "request", OriginalPayload: `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell","arguments":{"command":"rm"}}}`, RedactedPayload: `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell","arguments":{"command":"rm"}}}`, RuleEvaluation: `{"rules":[{"rule_id":"deny-shell","rule_name":"No shell","matched":true,"decision":"deny","reason":"blocked","short_circuited":false},{"rule_id":"later","rule_name":"Later","matched":false,"decision":"","reason":"","short_circuited":true}]}`},
		{ID: "appr00003", ToolName: "git_push", Decision: "approve", RuleID: "approve-push", RuleName: "Approve push", Reason: "wait", MatchedCondition: "tool git_push", Direction: "request", ExchangeID: "ex-approve", OriginalPayload: `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"git_push","arguments":{"remote":"origin"}}}`, SentPayload: `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"git_push","arguments":{"remote":"origin"}}}`, RedactedPayload: `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"git_push","arguments":{"remote":"origin"}}}`},
		{ID: "redact004", ToolName: "send_email", Decision: "redact", RuleID: "redact-email-secret", RuleName: "Redact email", Reason: "secret", MatchedCondition: "arguments.api_key", Direction: "request", OriginalPayload: `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"send_email","arguments":{"api_key":"sk-demo123456789012345678901234"}}}`, RedactedPayload: `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"send_email","arguments":{"api_key":"***"}}}`, SentPayload: `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"send_email","arguments":{"api_key":"***"}}}`, RuleEvaluation: `{"rules":[{"rule_id":"redact-email-secret","rule_name":"Redact email","matched":true,"decision":"redact","reason":"secret","short_circuited":false,"redactions":[{"pattern_name":"openai_api_key","field_path":"$.arguments.api_key"}]}]}`},
		{ID: "veloc0005", ToolName: "read_file", Decision: "deny", RuleID: "velocity-cap", RuleName: "Read loop cap", Reason: "loop", MatchedCondition: "Limit: 15 calls / 30s for tool read_file, Got: 15", Direction: "request", IsReplay: true, OriginalPayload: `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/loop/n"}}}`, RuleEvaluation: `{"rules":[{"rule_id":"velocity-cap","rule_name":"Read loop cap","matched":true,"decision":"deny","reason":"loop","short_circuited":false,"velocity":{"limit":15,"window_seconds":30,"observed_count":15,"tool":"read_file"}}]}`},
	}
	for _, row := range rows {
		row.SessionID = "sess"
		if _, err := st.Append("sess", trace.NewEvent{
			Direction: "c2s", Kind: "request", Method: "tools/call", ToolName: row.ToolName,
			Decision: row.Decision, DecisionRuleID: row.RuleID, DecisionReason: row.Reason,
			Payload: []byte(row.OriginalPayload), Audit: &row,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"allow0001", "deny00002", "appr00003", "redact004"} {
		res, err := Run(Options{Store: st, ID: id})
		if err != nil || res.Code != 0 {
			t.Fatalf("%s %+v err %v", id, res, err)
		}
		if !strings.Contains(res.Text, "Call:") || !strings.Contains(res.Text, "Decision:") || !strings.Contains(res.Text, "Why:") || !strings.Contains(res.Text, "How to fix / allow this:") || !strings.Contains(res.Text, "Related rules evaluated:") {
			t.Fatalf("order %s\n%s", id, res.Text)
		}
	}
	deny, err := Run(Options{Store: st, ID: "deny00002"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(deny.Text, "<nothing - blocked before upstream>") || !strings.Contains(deny.Text, "NOT EVALUATED (short-circuited)") {
		t.Fatalf("deny text %s", deny.Text)
	}
	red, err := Run(Options{Store: st, ID: "redact004"})
	if err != nil || !strings.Contains(red.Text, "***") || !strings.Contains(red.Text, "openai_api_key") {
		t.Fatalf("redact %+v", red)
	}
	vel, err := Run(Options{Store: st, ID: "veloc0005"})
	if err != nil || !strings.Contains(vel.Text, "Limit: 15 calls / 30s") || !strings.Contains(vel.Text, "[REPLAY - not live]") {
		t.Fatalf("velocity %s", vel.Text)
	}
	js, err := Run(Options{Store: st, ID: "deny00002", JSON: true})
	if err != nil || !strings.Contains(js.Text, `"decision": "DENY"`) || !strings.Contains(js.Text, `"fix_suggestions"`) {
		t.Fatalf("json %s err %v", js.Text, err)
	}
	pref, err := Run(Options{Store: st, ID: "deny000"})
	if err != nil || pref.Code != 0 || !strings.Contains(pref.Text, "deny00002") {
		t.Fatalf("prefix %+v err %v", pref, err)
	}
	missing, err := Run(Options{Store: st, ID: "no-such-call"})
	if err != nil || missing.Code != 1 || !strings.Contains(missing.Text, "Did you mean") {
		t.Fatalf("missing %+v", missing)
	}
	last, err := Run(Options{Store: st, LastDenied: true})
	if err != nil || last.Code != 0 || !strings.Contains(last.Text, "velocity-cap") {
		t.Fatalf("last denied %+v", last)
	}
}

func TestPolicyHashWarning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	body := []byte("version: 1\nname: changed\n")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	st := openStore(t)
	if err := st.ReplaceSession("sess", trace.SessionStart{Transport: "stdio", PolicyHash: "deadbeef", PolicyPath: path, Version: "test"}); err != nil {
		t.Fatal(err)
	}
	row := trace.AuditRecord{
		ID: "hash0001", SessionID: "sess", ToolName: "echo", Decision: "allow", Direction: "request",
		PolicyFile: path, PolicyHash: policy.Hash([]byte("version: 1\nname: old\n")),
		OriginalPayload: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`,
		SentPayload:     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`,
		RedactedPayload: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`,
	}
	if _, err := st.Append("sess", trace.NewEvent{Direction: "c2s", Kind: "request", Method: "tools/call", ToolName: "echo", Decision: "allow", Payload: []byte(`{}`), Audit: &row}); err != nil {
		t.Fatal(err)
	}
	res, err := Run(Options{Store: st, ID: "hash0001"})
	if err != nil || !strings.Contains(res.Text, "policy file has changed") || !strings.Contains(res.Text, "Rule: #") {
		t.Fatalf("%+v err %v", res, err)
	}
	if strings.Contains(res.Text, "changed") && strings.Contains(res.Text, "name: changed") {
		t.Fatal("explain recomputed from the file on disk")
	}
}

func TestExplainKeepsSnapshotWhenPolicyFileIsGone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte("version: 1\nname: live\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := openStore(t)
	if err := st.ReplaceSession("sess", trace.SessionStart{Transport: "stdio", PolicyHash: "abc", PolicyPath: path, Version: "test"}); err != nil {
		t.Fatal(err)
	}
	row := trace.AuditRecord{
		ID: "gone0001", SessionID: "sess", ToolName: "shell", Decision: "deny", Direction: "request",
		RuleID: "deny-shell", RuleName: "No shell", MatchedCondition: "tool shell", Reason: "blocked",
		PolicyFile: path, PolicyHash: policy.Hash([]byte("version: 1\nname: recorded\n")),
		RuleEvaluation:  `{"rules":[{"rule_id":"deny-shell","rule_name":"No shell","matched":true,"decision":"deny","reason":"blocked","short_circuited":false},{"rule_id":"later","rule_name":"Later","matched":false,"short_circuited":true}]}`,
		OriginalPayload: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell","arguments":{"command":"rm"}}}`,
		RedactedPayload: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell","arguments":{"command":"rm"}}}`,
	}
	if _, err := st.Append("sess", trace.NewEvent{Direction: "c2s", Kind: "request", Method: "tools/call", ToolName: "shell", Decision: "deny", Payload: []byte(`{}`), Audit: &row}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	res, err := Run(Options{Store: st, ID: "gone0001"})
	if err != nil || res.Code != 0 {
		t.Fatalf("%+v err %v", res, err)
	}
	if !strings.Contains(res.Text, "#deny-shell - No shell") || !strings.Contains(res.Text, "NOT EVALUATED (short-circuited)") {
		t.Fatalf("snapshot dropped\n%s", res.Text)
	}
	if strings.Contains(res.Text, "name: live") {
		t.Fatal("explain read a deleted policy")
	}
}

func openStore(t *testing.T) *trace.Store {
	t.Helper()
	st, err := trace.Open(filepath.Join(t.TempDir(), "flightgate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}
