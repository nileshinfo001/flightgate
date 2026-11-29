package trace

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrateAppendAndIdempotent(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	id, err := st.StartSession(SessionStart{
		Transport:  "stdio",
		Command:    "server",
		PolicyHash: "abc",
		Version:    "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 26 {
		t.Fatalf("id %q", id)
	}
	payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	seq, err := st.Append(id, NewEvent{
		Direction: "c2s",
		Kind:      "request",
		Method:    "tools/call",
		Payload:   payload,
		Decision:  "allow",
		Decisions: []DecisionRow{{
			Phase: "request", RuleSource: "default", Action: "allow", Severity: 10, Winner: true, Reason: "no rule matched",
		}},
	})
	if err != nil || seq != 1 {
		t.Fatalf("seq %d err %v", seq, err)
	}
	events, err := st.Events(id)
	if err != nil || len(events) != 1 || string(events[0].Payload) != string(payload) {
		t.Fatalf("events %+v err %v", events, err)
	}
	big := []byte(strings.Repeat("x", InlinePayloadMax+10))
	if _, err := st.Append(id, NewEvent{Direction: "s2c", Kind: "response", Payload: big}); err != nil {
		t.Fatal(err)
	}
	events, err = st.Events(id)
	if err != nil || len(events) != 2 || len(events[1].Payload) != len(big) {
		t.Fatalf("blob len %d err %v", len(events[1].Payload), err)
	}
	aid, err := st.CreateApproval(id, "ex", "rule", "why", `{"tool":"delete_file"}`)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := st.ResolveApproval(aid, "approved", "cli")
	if err != nil || !ok {
		t.Fatalf("resolve %v %v", ok, err)
	}
	ok, err = st.ResolveApproval(aid, "denied", "cli")
	if err != nil || ok {
		t.Fatal("second resolve should not stick")
	}
}
