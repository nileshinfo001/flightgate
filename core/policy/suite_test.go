package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nileshmishra/flightgate/core/redact"
)

func TestPrecedenceTable(t *testing.T) {
	cases := []struct {
		name   string
		order  []string
		want   Action
		rule   string
		redact bool
	}{
		{"deny beats approve redact allow", []string{"allow", "redact", "approve", "deny"}, ActionDeny, "r-deny", false},
		{"approve beats redact and allow", []string{"allow", "redact", "approve"}, ActionApprove, "r-approve", true},
		{"redact beats allow", []string{"allow", "redact"}, ActionRedact, "r-redact", true},
		{"allow stands alone", []string{"allow"}, ActionAllow, "r-allow", false},
		{"later deny still wins", []string{"approve", "deny"}, ActionDeny, "r-deny", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := loadActions(t, tc.order)
			args := map[string]any{"token": "ghp_" + strings.Repeat("b", 36), "note": strings.Repeat("n", 80)}
			before, _ := json.Marshal(args)
			got := decide(p, "tools/call", "shell", args)
			after, _ := json.Marshal(args)
			if string(before) != string(after) {
				t.Fatalf("arguments mutated: %s -> %s", before, after)
			}
			if got.Action != tc.want || got.RuleID != tc.rule {
				t.Fatalf("got %s %s, want %s %s", got.Action, got.RuleID, tc.want, tc.rule)
			}
			if tc.redact && len(got.RedactOps) == 0 {
				t.Fatal("expected redact ops to stack under the winning gate")
			}
			if tc.want == ActionDeny && len(got.RedactOps) != 0 {
				t.Fatalf("deny dropped redact ops, got %+v", got.RedactOps)
			}
		})
	}
}

func TestApproveAndRedactKeepsUntruncatedFields(t *testing.T) {
	p := loadActions(t, []string{"redact", "approve"})
	note := strings.Repeat("operator-visible-", 8)
	args := map[string]any{"token": "raw-token", "note": note}
	got := decide(p, "tools/call", "shell", args)
	if got.Action != ActionApprove || len(got.RedactOps) != 1 {
		t.Fatalf("decision %+v ops %d", got.Action, len(got.RedactOps))
	}
	msg := map[string]any{
		"params": map[string]any{"arguments": map[string]any{"token": "raw-token", "note": note}},
	}
	hits := redact.ApplyPaths(msg, got.RedactOps)
	out := msg["params"].(map[string]any)["arguments"].(map[string]any)
	if out["token"] != "***" || out["note"] != note {
		t.Fatalf("masked args %#v hits %+v", out, hits)
	}
	if args["token"] != "raw-token" || args["note"] != note {
		t.Fatalf("evaluator mutated input %#v", args)
	}
}

func TestEvaluateIsPureAndImmutable(t *testing.T) {
	p, err := Load([]byte(`
version: 1
rules:
  - id: deny-shell
    name: No shell
    reason: blocked
    action: deny
    match:
      method: tools/call
      tool: shell
  - id: later
    reason: later
    action: allow
    match:
      method: tools/call
      tool: shell
`))
	if err != nil {
		t.Fatal(err)
	}
	nested := map[string]any{"items": []any{"a", map[string]any{"k": "v"}}}
	args := map[string]any{"command": "rm", "nested": nested}
	snap, _ := json.Marshal(args)
	in := Input{
		Phase: "request", Direction: "c2s", Method: "tools/call", Tool: "shell",
		Arguments: args,
		Document:  map[string]any{"method": "tools/call", "tool": "shell", "arguments": args},
	}
	first := p.Evaluate(in)
	second := p.Evaluate(in)
	if first.Action != second.Action || first.RuleID != second.RuleID || first.Reason != second.Reason || first.MatchedCondition != second.MatchedCondition {
		t.Fatalf("decisions diverged: %+v vs %+v", first, second)
	}
	if !reflect.DeepEqual(first.Evaluations, second.Evaluations) {
		t.Fatalf("evaluations diverged\n%#v\n%#v", first.Evaluations, second.Evaluations)
	}
	again, _ := json.Marshal(args)
	if string(snap) != string(again) {
		t.Fatalf("input changed %s -> %s", snap, again)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	stopped := p.EvaluateContext(cancelled, in)
	if stopped.Action != ActionDeny || stopped.RuleID != "cancelled" {
		t.Fatalf("cancelled %+v", stopped)
	}
	if len(stopped.Evaluations) != 0 {
		t.Fatal("cancelled evaluation ran rules")
	}
}

func TestShortCircuitRecordsMatchMissAndSkip(t *testing.T) {
	p, err := Load([]byte(`
version: 1
rules:
  - id: miss
    name: Other tool
    reason: not this tool
    action: allow
    match:
      method: tools/call
      tool: echo
  - id: deny-shell
    name: No shell
    reason: blocked
    action: deny
    match:
      method: tools/call
      tool: shell
  - id: later
    name: Later allow
    reason: would allow
    action: allow
    match:
      method: tools/call
      tool: shell
`))
	if err != nil {
		t.Fatal(err)
	}
	got := decide(p, "tools/call", "shell", nil)
	if len(got.Evaluations) != 3 {
		t.Fatalf("evals %+v", got.Evaluations)
	}
	if got.Evaluations[0].Matched || got.Evaluations[0].ShortCircuited {
		t.Fatalf("miss %+v", got.Evaluations[0])
	}
	if !got.Evaluations[1].Matched || got.Evaluations[1].Decision != string(ActionDeny) {
		t.Fatalf("deny %+v", got.Evaluations[1])
	}
	if got.Evaluations[2].Matched || !got.Evaluations[2].ShortCircuited || got.Evaluations[2].Decision != "" {
		t.Fatalf("skip %+v", got.Evaluations[2])
	}
	if len(got.Matches) != 1 || got.Matches[0].RuleID != "deny-shell" {
		t.Fatalf("matches %+v", got.Matches)
	}
}

func TestMalformedPolicyAndNestedArguments(t *testing.T) {
	if _, err := Load([]byte("version: [\n")); err == nil || !strings.Contains(err.Error(), "parse yaml") {
		t.Fatalf("yaml: %v", err)
	}
	_, err := Load([]byte("version: 1\nrules:\n  - {id: bare, reason: r, match: {tool: shell}}\n"))
	if err == nil || !strings.Contains(err.Error(), "bare") || !strings.Contains(err.Error(), "action is required") || !strings.Contains(err.Error(), "line ") {
		t.Fatalf("missing action: %v", err)
	}
	_, err = Load([]byte("version: 1\nrules:\n  - {reason: r, action: deny, match: {tool: shell}}\n"))
	if err == nil || !strings.Contains(err.Error(), "rule id is required") {
		t.Fatalf("missing id: %v", err)
	}
	_, err = Load([]byte("version: 1\nrules:\n  - {id: x, action: deny, match: {tool: shell}}\n"))
	if err == nil || !strings.Contains(err.Error(), "reason is required") {
		t.Fatalf("missing reason: %v", err)
	}
	_, err = Load([]byte("version: 1\nrules:\n  - {id: x, reason: r, action: drop, match: {tool: shell}}\n"))
	if err == nil || !strings.Contains(err.Error(), "deny | approve | redact | allow") {
		t.Fatalf("bad action: %v", err)
	}

	p, err := Load([]byte(`
version: 1
rules:
  - id: nested
    reason: nested path
    action: deny
    match:
      method: tools/call
      tool: shell
      arguments:
        command:
          regex: '^rm'
`))
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{
		"command": "rm -rf /",
		"tree": map[string]any{
			"level": []any{map[string]any{"deeper": []any{"x", map[string]any{"y": "z"}}}},
		},
	}
	before, _ := json.Marshal(args)
	got := decide(p, "tools/call", "shell", args)
	after, _ := json.Marshal(args)
	if got.Action != ActionDeny || got.RuleID != "nested" {
		t.Fatalf("nested %+v", got)
	}
	if string(before) != string(after) {
		t.Fatal("nested arguments were mutated")
	}
}

func TestPresetsAllowAndBlock(t *testing.T) {
	readOnly, _, err := LoadFile(filepath.Join("..", "..", "testdata", "presets", "read-only.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := decide(readOnly, "tools/call", "read_file", map[string]any{"path": "/tmp/a"}); got.Action != ActionAllow {
		t.Fatalf("read-only allow %+v", got)
	}
	for _, tool := range []string{"shell", "write_file", "delete_file", "git_push"} {
		args := map[string]any{"path": "/tmp/a"}
		if tool == "shell" {
			args = map[string]any{"command": "ls"}
		}
		if got := decide(readOnly, "tools/call", tool, args); got.Action != ActionDeny {
			t.Fatalf("read-only %s %+v", tool, got)
		}
	}

	git, _, err := LoadFile(filepath.Join("..", "..", "testdata", "presets", "git-and-fs-guardrails.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := decide(git, "tools/call", "shell", map[string]any{"command": "git status"}); got.Action != ActionAllow {
		t.Fatalf("git status %+v", got)
	}
	if got := decide(git, "tools/call", "shell", map[string]any{"command": "rm -rf /"}); got.Action != ActionDeny || got.RuleID != "deny-shell" {
		t.Fatalf("shell %+v", got)
	}
	if got := decide(git, "tools/call", "read_file", map[string]any{"path": "/work/.env"}); got.Action != ActionDeny || got.RuleID != "deny-dotenv" {
		t.Fatalf("dotenv %+v", got)
	}
	if got := decide(git, "tools/call", "read_file", map[string]any{"path": "/tmp/notes.txt"}); got.Action != ActionAllow {
		t.Fatalf("notes %+v", got)
	}
	if got := decide(git, "tools/call", "git_push", map[string]any{"remote": "origin"}); got.Action != ActionApprove {
		t.Fatalf("push %+v", got)
	}

	secrets, _, err := LoadFile(filepath.Join("..", "..", "testdata", "presets", "secret-redaction.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := decide(secrets, "tools/call", "github_create", map[string]any{"token": "x"}); got.Action != ActionRedact || got.RuleID != "redact-token-arg" {
		t.Fatalf("token %+v", got)
	}
	if got := decide(secrets, "tools/call", "send_email", map[string]any{"api_key": "x"}); got.Action != ActionRedact || got.RuleID != "redact-api-key-arg" {
		t.Fatalf("api %+v", got)
	}
	if got := decide(secrets, "tools/call", "echo", map[string]any{"text": "hi"}); got.Action != ActionAllow {
		t.Fatalf("echo %+v", got)
	}
	resp := secrets.Evaluate(Input{
		Phase: "response", Method: "tools/call", Tool: "read_file",
		Arguments: map[string]any{"path": "/home/user/.env"},
		Document:  map[string]any{"result": map[string]any{"content": "OPENAI_API_KEY=sk-demo123456789012345678901234"}},
	})
	if resp.Action != ActionRedact || resp.RuleID != "redact-dotenv-result" {
		t.Fatalf("response %+v", resp)
	}
}

func TestVelocityBoundaryWindowIsolationAndRace(t *testing.T) {
	cap10, err := Load([]byte(`
version: 1
rules:
  - id: read-cap
    name: Read cap
    reason: too many reads
    action: deny
    match:
      method: tools/call
      tool: read_file
    velocity:
      limit: 10
      window_seconds: 10
`))
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var tr VelocityTracker
	for i := 1; i <= 10; i++ {
		got := observeDecision(t, cap10, &tr, "read_file", base)
		if got.Action != ActionAllow || len(got.Evaluations) == 0 || got.Evaluations[0].Velocity == nil || got.Evaluations[0].Velocity.ObservedCount != i {
			t.Fatalf("call %d %+v", i, got)
		}
	}
	denied := observeDecision(t, cap10, &tr, "read_file", base)
	if denied.Action != ActionDeny || denied.RuleID != "read-cap" || denied.Velocity == nil || denied.Velocity.Limit != 10 || denied.Velocity.WindowSeconds != 10 || denied.Velocity.ObservedCount != 11 {
		t.Fatalf("call 11 %+v", denied)
	}
	if !strings.Contains(denied.MatchedCondition, "Limit: 10 calls / 10s for tool read_file, Got: 11") {
		t.Fatalf("condition %q", denied.MatchedCondition)
	}

	window, err := Load([]byte(`
version: 1
rules:
  - id: read-cap
    reason: too many reads
    action: deny
    match:
      method: tools/call
      tool: read_file
    velocity:
      limit: 2
      window_seconds: 10
`))
	if err != nil {
		t.Fatal(err)
	}
	var reset VelocityTracker
	if got := observeAction(t, window, &reset, "read_file", base); got != ActionAllow {
		t.Fatal(got)
	}
	if got := observeAction(t, window, &reset, "read_file", base.Add(time.Second)); got != ActionAllow {
		t.Fatal(got)
	}
	if got := observeAction(t, window, &reset, "read_file", base.Add(2*time.Second)); got != ActionDeny {
		t.Fatal(got)
	}
	if got := observeAction(t, window, &reset, "read_file", base.Add(12*time.Second)); got != ActionAllow {
		t.Fatalf("window did not reset: %s", got)
	}

	split, err := Load([]byte(`
version: 1
rules:
  - id: read-cap
    reason: too many reads
    action: deny
    match:
      method: tools/call
      tool: read_file
    velocity:
      limit: 2
      window_seconds: 10
  - id: shell-cap
    reason: too many shells
    action: deny
    match:
      method: tools/call
      tool: shell
    velocity:
      limit: 2
      window_seconds: 10
`))
	if err != nil {
		t.Fatal(err)
	}
	var isolated VelocityTracker
	if got := observeAction(t, split, &isolated, "read_file", base); got != ActionAllow {
		t.Fatal(got)
	}
	if got := observeAction(t, split, &isolated, "read_file", base); got != ActionAllow {
		t.Fatal(got)
	}
	if got := observeAction(t, split, &isolated, "read_file", base); got != ActionDeny {
		t.Fatal(got)
	}
	if got := observeAction(t, split, &isolated, "shell", base); got != ActionAllow {
		t.Fatalf("shell shared the read cap: %s", got)
	}
	var sessionA, sessionB VelocityTracker
	if got := observeAction(t, split, &sessionA, "shell", base); got != ActionAllow {
		t.Fatal(got)
	}
	if got := observeAction(t, split, &sessionA, "shell", base); got != ActionAllow {
		t.Fatal(got)
	}
	if got := observeAction(t, split, &sessionA, "shell", base); got != ActionDeny {
		t.Fatal(got)
	}
	if got := observeAction(t, split, &sessionB, "shell", base); got != ActionAllow {
		t.Fatalf("second session inherited the cap: %s", got)
	}

	global, err := Load([]byte(`
version: 1
rules:
  - id: any-tool
    reason: global cap
    action: deny
    match:
      method: tools/call
    velocity:
      limit: 2
      window_seconds: 30
`))
	if err != nil {
		t.Fatal(err)
	}
	var shared VelocityTracker
	if got := observeAction(t, global, &shared, "read_file", base); got != ActionAllow {
		t.Fatal(got)
	}
	second := observeDecision(t, global, &shared, "shell", base)
	if second.Action != ActionAllow || len(second.Evaluations) == 0 || second.Evaluations[0].Velocity == nil || second.Evaluations[0].Velocity.ObservedCount != 2 {
		t.Fatalf("second global call %+v", second)
	}
	third := observeDecision(t, global, &shared, "echo", base)
	if third.Action != ActionDeny || third.RuleID != "any-tool" || third.Velocity == nil || third.Velocity.ObservedCount != 3 {
		t.Fatalf("global cap %+v", third)
	}

	const n = 20
	const limit = 10
	burst, err := Load([]byte(fmt.Sprintf(`
version: 1
rules:
  - id: burst
    reason: burst
    action: deny
    match:
      method: tools/call
      tool: read_file
    velocity:
      limit: %d
      window_seconds: 30
`, limit)))
	if err != nil {
		t.Fatal(err)
	}
	var burstTrack VelocityTracker
	counts := make([]int, n)
	actionsB := make([]Action, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			in := Input{Phase: "request", Method: "tools/call", Tool: "read_file"}
			obs := burstTrack.Observe(burst, in, base)
			counts[i] = obs["burst"]
			in.Observed = obs
			actionsB[i] = burst.Evaluate(in).Action
		}(i)
	}
	close(start)
	wg.Wait()
	sorted := append([]int(nil), counts...)
	sort.Ints(sorted)
	for i := 0; i < n; i++ {
		if sorted[i] != i+1 {
			t.Fatalf("counts %v", sorted)
		}
	}
	var allows, denies int
	for _, action := range actionsB {
		switch action {
		case ActionAllow:
			allows++
		case ActionDeny:
			denies++
		default:
			t.Fatalf("unexpected %s", action)
		}
	}
	if allows != limit || denies != n-limit {
		t.Fatalf("allows %d denies %d", allows, denies)
	}
}

func observeAction(t *testing.T, p *Policy, tr *VelocityTracker, tool string, now time.Time) Action {
	t.Helper()
	return observeDecision(t, p, tr, tool, now).Action
}

func observeDecision(t *testing.T, p *Policy, tr *VelocityTracker, tool string, now time.Time) Decision {
	t.Helper()
	in := Input{Phase: "request", Method: "tools/call", Tool: tool}
	in.Observed = tr.Observe(p, in, now)
	return p.Evaluate(in)
}

func loadActions(t *testing.T, actions []string) *Policy {
	t.Helper()
	var b strings.Builder
	b.WriteString("version: 1\nrules:\n")
	for _, action := range actions {
		fmt.Fprintf(&b, "  - id: r-%s\n    reason: %s\n    action: %s\n    match:\n      method: tools/call\n      tool: shell\n", action, action, action)
		if action == "redact" {
			b.WriteString("    redact:\n      - path: $.arguments.token\n        class: github_pat\n        replacement: '***'\n")
		}
	}
	p, err := Load([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	return p
}
