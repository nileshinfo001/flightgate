package replay

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nileshmishra/flightgate/core/policy"
	"github.com/nileshmishra/flightgate/core/protocol"
	"github.com/nileshmishra/flightgate/core/trace"
)

func TestReplay_ZeroSideEffects(t *testing.T) {
	st := openStore(t)
	sid := start(t, st)
	specs := []struct {
		id   string
		tool string
		args map[string]any
	}{
		{"del-1", "delete_file", map[string]any{"path": "/prod/users.db"}},
		{"push-1", "git_push", map[string]any{"remote": "origin", "branch": "main"}},
		{"mail-1", "send_email", map[string]any{"api_key": "secret"}},
	}
	for _, spec := range specs {
		appendExchange(t, st, sid, spec.id, spec.tool, spec.args, "deny", `{"jsonrpc":"2.0","result":{"ok":false}}`)
	}
	player, err := Load(st, sid)
	if err != nil {
		t.Fatal(err)
	}
	up := &countingUpstream{}
	for _, spec := range specs {
		live := callFrame(spec.id+"-live", spec.tool, spec.args)
		got, err := player.Playback(live, up.RoundTrip)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := protocol.Parse(got)
		if err != nil || msg.IDKey() != `"`+spec.id+`-live"` {
			t.Fatalf("playback %s id %q err %v", got, msg.IDKey(), err)
		}
	}
	if up.n != 0 {
		t.Fatalf("upstream calls %d", up.n)
	}
	if _, err := player.Playback(callFrame("x", "echo", nil), up.RoundTrip); err == nil {
		t.Fatal("expected end of trace")
	}
	if up.n != 0 {
		t.Fatalf("upstream calls after eof %d", up.n)
	}
}

func TestReplay_SamePolicy_NoDiff(t *testing.T) {
	pol := policyYAML(t, "approve")
	events, audits := recorded(t, pol)
	got, err := Diff(events, audits, DiffOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Changes) != 0 {
		t.Fatalf("diffs %+v", got.Changes)
	}
	if len(got.Decisions) != 3 {
		t.Fatalf("decisions %+v", got.Decisions)
	}
}

func TestReplay_ModifiedPolicy_Diff(t *testing.T) {
	original := policyYAML(t, "approve")
	events, audits := recorded(t, original)
	modified := policyYAML(t, "deny")
	got, err := Diff(events, audits, DiffOptions{Policy: modified})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Changes) != 1 {
		t.Fatalf("diffs %+v", got.Changes)
	}
	change := got.Changes[0]
	if change.ID != "push-1" || change.Tool != "git_push" || change.Old != "APPROVE" || change.New != "DENY" {
		t.Fatalf("change %+v", change)
	}
}

func TestReplay_DeletedPolicyFile(t *testing.T) {
	pol := policyYAML(t, "approve")
	events, audits := recorded(t, pol)
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	body := []byte("version: 1\nname: recorded\n")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	hash := policy.Hash(body)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	got, err := Diff(events, audits, DiffOptions{PolicyPath: path, RecordedHash: hash})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Warning, "policy hash mismatch") {
		t.Fatalf("warning %q", got.Warning)
	}
	if len(got.Changes) != 0 {
		t.Fatalf("snapshot recomputed %+v", got.Changes)
	}
	joined := strings.Join(got.Decisions, " ")
	if !strings.Contains(joined, "push-1=APPROVE") || !strings.Contains(joined, "mail-1=REDACT") || !strings.Contains(joined, "del-1=DENY") {
		t.Fatalf("decisions %v", got.Decisions)
	}
}

func TestReplay_Deterministic(t *testing.T) {
	pol := policyYAML(t, "approve")
	events, audits := recorded(t, pol)
	first, err := Diff(events, audits, DiffOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	second, err := Diff(events, audits, DiffOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("first %+v second %+v", first, second)
	}
}

func TestReplay_PlaybackEdges(t *testing.T) {
	st := openStore(t)
	sid := start(t, st)
	appendExchange(t, st, sid, "only", "echo", map[string]any{"text": "hi"}, "allow", `{"jsonrpc":"2.0","result":{"ok":true}}`)
	player, err := Load(st, sid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := player.ResponseFor([]byte("{")); err == nil {
		t.Fatal("bad json accepted")
	}
	if _, err := player.ResponseFor([]byte(`{"jsonrpc":"2.0","result":{}}`)); err == nil {
		t.Fatal("non-request accepted")
	}
	if _, err := player.ResponseFor(callFrame("nope", "echo", map[string]any{"text": "other"})); err == nil {
		t.Fatal("divergent request accepted")
	}
	player, err = Load(st, sid)
	if err != nil {
		t.Fatal(err)
	}
	bare := callFrame("z", "echo", map[string]any{"text": "hi"})
	if _, err := player.ResponseFor(bare); err != nil {
		t.Fatal(err)
	}
}

type countingUpstream struct{ n int }

func (c *countingUpstream) RoundTrip([]byte) ([]byte, error) {
	c.n++
	return []byte(`{"jsonrpc":"2.0","id":1,"result":{"live":true}}`), nil
}

func recorded(t *testing.T, pol *policy.Policy) ([]trace.Event, []trace.AuditRecord) {
	t.Helper()
	calls := []struct {
		id   string
		tool string
		args map[string]any
	}{
		{"push-1", "git_push", map[string]any{"remote": "origin", "branch": "main"}},
		{"mail-1", "send_email", map[string]any{"to": "ops@example.com", "api_key": "sk-demo123456789012345678901234"}},
		{"del-1", "delete_file", map[string]any{"path": "/prod/users.db"}},
	}
	var events []trace.Event
	var audits []trace.AuditRecord
	for i, call := range calls {
		raw := callFrame(call.id, call.tool, call.args)
		msg, err := protocol.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		tool, args := msg.Tool()
		d := pol.Evaluate(policy.Input{
			Phase: "request", Method: "tools/call", Tool: tool, Arguments: args,
			Document: msg.Document(tool, "", args),
		})
		rules, err := json.Marshal(map[string]any{"rules": d.Evaluations})
		if err != nil {
			t.Fatal(err)
		}
		ex := "ex-" + call.id
		events = append(events, trace.Event{
			Seq: i + 1, Direction: "c2s", Kind: "request", Method: "tools/call", ToolName: tool,
			Decision: strings.ToUpper(string(d.Action)), DecisionRuleID: d.RuleID,
			ExchangeID: ex, JSONRPCID: call.id, Payload: raw,
		})
		audits = append(audits, trace.AuditRecord{
			ID: call.id, ExchangeID: ex, ToolName: tool, Decision: string(d.Action),
			RuleID: d.RuleID, RuleEvaluation: string(rules), Direction: "request",
		})
	}
	return events, audits
}

func policyYAML(t *testing.T, pushAction string) *policy.Policy {
	t.Helper()
	p, err := policy.Load([]byte(`
version: 1
rules:
  - id: approve-push
    reason: wait
    action: ` + pushAction + `
    match:
      method: tools/call
      tool: git_push
  - id: redact-mail
    reason: hide
    action: redact
    match:
      method: tools/call
      tool: send_email
    redact:
      - path: $.arguments.api_key
        class: openai_api_key
        replacement: '***'
  - id: deny-delete
    reason: blocked
    action: deny
    match:
      method: tools/call
      tool: delete_file
`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func appendExchange(t *testing.T, st *trace.Store, sid, id, tool string, args map[string]any, decision, response string) {
	t.Helper()
	raw := callFrame(id, tool, args)
	msg, err := protocol.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := msg.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	ex := "ex-" + id
	if _, err := st.Append(sid, trace.NewEvent{
		Direction: "c2s", Kind: "request", Method: "tools/call", ToolName: tool,
		JSONRPCID: id, JSONRPCIDType: "string", ExchangeID: ex, Fingerprint: fp,
		Decision: decision, Payload: raw,
	}); err != nil {
		t.Fatal(err)
	}
	resp := []byte(strings.Replace(response, "{", `{"id":"`+id+`",`, 1))
	if _, err := st.Append(sid, trace.NewEvent{
		Direction: "s2c", Kind: "response", Method: "tools/call", ToolName: tool,
		JSONRPCID: id, ExchangeID: ex, Payload: resp,
	}); err != nil {
		t.Fatal(err)
	}
}

func callFrame(id, tool string, args map[string]any) []byte {
	if args == nil {
		args = map[string]any{}
	}
	b, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      tool,
			"arguments": args,
		},
	})
	if err != nil {
		panic(err)
	}
	return b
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

func start(t *testing.T, st *trace.Store) string {
	t.Helper()
	id, err := st.StartSession(trace.SessionStart{Transport: "replay", PolicyHash: "abc", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return id
}
