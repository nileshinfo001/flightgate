package policy

import (
	"strings"
	"testing"
	"time"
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

func TestVelocityAndResponsePhase(t *testing.T) {
	p, err := Load([]byte(`
version: 1
rules:
  - id: velocity-cap
    name: Read loop cap
    reason: too many reads
    on: request
    action: deny
    match:
      method: tools/call
      tool: read_file
    velocity:
      limit: 2
      window_seconds: 30
  - id: hide-result
    name: Hide result
    reason: mask tool output
    on: response
    action: redact
    match:
      method: tools/call
      tool: read_file
    redact:
      - path: $.result.content
        class: openai_api_key
        replacement: '***'
`))
	if err != nil {
		t.Fatal(err)
	}
	var tr VelocityTracker
	var last Decision
	var actions []Action
	for i := 1; i <= 3; i++ {
		in := Input{Phase: "request", Method: "tools/call", Tool: "read_file", Arguments: map[string]any{"path": "/tmp/a"}}
		in.Observed = tr.Observe(p, in, time.Now())
		last = p.Evaluate(in)
		actions = append(actions, last.Action)
	}
	if actions[0] != ActionAllow || actions[1] != ActionAllow || actions[2] != ActionDeny || last.RuleID != "velocity-cap" || last.Velocity == nil || last.Velocity.ObservedCount != 3 {
		t.Fatalf("velocity actions %v %+v", actions, last)
	}
	var short bool
	for _, ev := range last.Evaluations {
		if ev.RuleID == "hide-result" && ev.ShortCircuited {
			short = true
		}
	}
	if !short {
		t.Fatalf("evals %+v", last.Evaluations)
	}
	resp := p.Evaluate(Input{
		Phase: "response", Method: "tools/call", Tool: "read_file",
		Arguments: map[string]any{"path": "/tmp/a"},
		Document:  map[string]any{"result": map[string]any{"content": "sk-abcdefghijklmnopqrstuvwxyz"}},
	})
	if resp.Action != ActionRedact || resp.RuleID != "hide-result" {
		t.Fatalf("response %+v", resp)
	}
}

func TestBadActionNamesTheRule(t *testing.T) {
	_, err := Load([]byte(`
version: 1
rules:
  - id: bad-rule
    reason: no
    action: drop
    match:
      tool: shell
`))
	if err == nil || !strings.Contains(err.Error(), "bad-rule") || !strings.Contains(err.Error(), "deny | approve | redact | allow") {
		t.Fatalf("err %v", err)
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
