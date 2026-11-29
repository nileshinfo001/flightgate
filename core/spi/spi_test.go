package spi

import "testing"

import "github.com/nileshmishra/flightgate/core/policy"

type tighten struct{ action policy.Action }

func (t tighten) ID() string { return "test" }

func (t tighten) Tighten(Context, policy.Decision) (policy.Decision, error) {
	return policy.Decision{Action: t.action, RuleID: "pro", Reason: "pro"}, nil
}

func TestLooseningIsIgnored(t *testing.T) {
	in := policy.Decision{Action: policy.ActionDeny, RuleID: "deny-shell", Reason: "blocked", SecretClasses: []string{"github_pat"}}
	out := Apply([]Extension{tighten{action: policy.ActionAllow}}, Context{}, in)
	if out.Action != policy.ActionDeny || out.RuleID != "deny-shell" {
		t.Fatalf("%+v", out)
	}
	if len(out.SecretClasses) != 1 {
		t.Fatal("secret classes dropped")
	}
}

func TestCanRaiseSeverity(t *testing.T) {
	in := policy.Decision{Action: policy.ActionAllow, Reason: "no rule matched"}
	out := Apply([]Extension{tighten{action: policy.ActionDeny}}, Context{Method: "tools/call"}, in)
	if out.Action != policy.ActionDeny || out.RuleID != "pro" {
		t.Fatalf("%+v", out)
	}
}
