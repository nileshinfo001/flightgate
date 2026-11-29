package policy

import (
	"strings"
	"testing"
)

func TestStarterSeverityAndExceptions(t *testing.T) {
	p, _, err := LoadFile("../../testdata/policy.starter.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if got := decide(p, "tools/call", "shell", map[string]any{"command": "rm -rf /"}); got.Action != ActionDeny || got.RuleID != "deny-shell" {
		t.Fatalf("shell rm: %+v", got)
	}
	if got := decide(p, "tools/call", "shell", map[string]any{"command": "git status"}); got.Action != ActionAllow {
		t.Fatalf("git status: %+v", got)
	}
	if got := decide(p, "tools/call", "shell", map[string]any{"command": "git status && rm -rf /"}); got.Action != ActionDeny {
		t.Fatalf("chained git status: %+v", got)
	}
	if got := decide(p, "tools/call", "read_file", map[string]any{"path": "app/.env"}); got.Action != ActionDeny || got.RuleID != "deny-dotenv-path" {
		t.Fatalf("dotenv: %+v", got)
	}
	if got := decide(p, "resources/read", "", nil); got.Action != ActionAllow {
		t.Fatal(got.Action)
	}
	env := decideURI(p, "resources/read", "file:///work/.env")
	if env.Action != ActionDeny || env.RuleID != "deny-dotenv-uri" {
		t.Fatalf("dotenv uri: %+v", env)
	}
	if got := decide(p, "tools/call", "delete_file", map[string]any{"path": "a"}); got.Action != ActionApprove {
		t.Fatalf("approve: %+v", got)
	}
	tok := decide(p, "tools/call", "github_create", map[string]any{"token": "x"})
	if tok.Action != ActionRedact || len(tok.RedactOps) != 1 {
		t.Fatalf("redact: %+v", tok)
	}
}

func TestDenyBeatsEarlierAllow(t *testing.T) {
	p, err := Load([]byte(`
version: 1
rules:
  - id: allow-shell
    reason: allow it
    action: allow
    match:
      method: tools/call
      tool: shell
  - id: deny-shell
    reason: block it
    action: deny
    match:
      method: tools/call
      tool: shell
`))
	if err != nil {
		t.Fatal(err)
	}
	got := decide(p, "tools/call", "shell", nil)
	if got.Action != ActionDeny || got.RuleID != "deny-shell" {
		t.Fatalf("%+v", got)
	}
	if len(got.Matches) != 2 || !got.Matches[1].Winner {
		t.Fatalf("matches %+v", got.Matches)
	}
}

func TestApproveKeepsRedactOps(t *testing.T) {
	p, err := Load([]byte(`
version: 1
rules:
  - id: approve-it
    reason: wait
    action: approve
    match:
      method: tools/call
      tool: delete_file
  - id: hide-token
    reason: hide
    action: redact
    match:
      method: tools/call
      tool: delete_file
    redact:
      - path: $.arguments.token
        class: github_pat
`))
	if err != nil {
		t.Fatal(err)
	}
	got := decide(p, "tools/call", "delete_file", map[string]any{"token": "x"})
	if got.Action != ActionApprove || len(got.RedactOps) != 1 {
		t.Fatalf("%+v ops=%d", got.Action, len(got.RedactOps))
	}
}

func TestRejectsUnknownAndDuplicate(t *testing.T) {
	if _, err := Load([]byte("version: 1\nrate: {}\n")); err == nil || !strings.Contains(err.Error(), "unknown fields") {
		t.Fatalf("rate: %v", err)
	}
	_, err := Load([]byte(`
version: 1
rules:
  - {id: a, reason: r, action: deny, match: {method: tools/call}}
  - {id: a, reason: r, action: deny, match: {method: tools/call}}
`))
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("dup: %v", err)
	}
}

func decide(p *Policy, method, tool string, args map[string]any) Decision {
	return p.Evaluate(Input{
		Phase: "request", Direction: "c2s", Method: method, Tool: tool, Arguments: args,
		Document: map[string]any{"method": method, "tool": tool, "arguments": args},
	})
}

func decideURI(p *Policy, method, uri string) Decision {
	return p.Evaluate(Input{
		Phase: "request", Direction: "c2s", Method: method, URI: uri,
		Document: map[string]any{"method": method, "uri": uri},
	})
}
