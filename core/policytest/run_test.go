package policytest

import (
	"strings"
	"testing"

	"github.com/nileshmishra/flightgate/core/policy"
)

func TestAdHocAndDiff(t *testing.T) {
	newPol, err := policy.Load([]byte(`
version: 1
rules:
  - id: deny-shell
    reason: no
    action: deny
    match:
      method: tools/call
      tool: shell
`))
	if err != nil {
		t.Fatal(err)
	}
	oldPol, err := policy.Load([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	var buf strings.Builder
	sum, err := Run(Options{
		Policy: newPol,
		Old:    oldPol,
		Calls:  []Call{{ID: "1", Tool: "shell", Args: map[string]any{"command": "rm"}}},
		Out:    &buf,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Exit != 1 || sum.Changed != 1 || sum.Deny != 1 {
		t.Fatalf("summary %+v\n%s", sum, buf.String())
	}
	if !strings.Contains(buf.String(), "Old Decision") || !strings.Contains(buf.String(), "ALLOW -> DENY") {
		t.Fatalf("table %s", buf.String())
	}
	buf.Reset()
	ok, err := Run(Options{
		Policy: oldPol,
		Calls:  []Call{{Tool: "echo", Args: map[string]any{"text": "hi"}}},
		Out:    &buf,
	})
	if err != nil || ok.Exit != 0 || ok.Allow != 1 {
		t.Fatalf("allow %+v err %v", ok, err)
	}
	buf.Reset()
	failed, err := Run(Options{
		Policy:     newPol,
		Calls:      []Call{{Tool: "shell"}},
		FailOnDeny: true,
		Out:        &buf,
	})
	if err != nil || failed.Exit != 1 {
		t.Fatalf("fail-on-deny %+v", failed)
	}
}

func TestParseCalls(t *testing.T) {
	calls, err := ParseCalls([]byte(`[{"id":"a","tool":"echo","args":{"text":"hi"}}]`))
	if err != nil || len(calls) != 1 || calls[0].Tool != "echo" {
		t.Fatalf("%+v err %v", calls, err)
	}
}
