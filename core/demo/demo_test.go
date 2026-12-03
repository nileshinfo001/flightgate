package demo

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nileshmishra/flightgate/core/explain"
	"github.com/nileshmishra/flightgate/core/trace"
)

func TestDemoIncidentSpeedZeroThenExplain(t *testing.T) {
	st, err := trace.Open(filepath.Join(t.TempDir(), "flightgate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var out strings.Builder
	err = Run(context.Background(), Options{Store: st, Speed: 0, NoColor: true, Out: &out, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "REPLAY - No live side effects") || !strings.Contains(text, "Run: flightgate explain --last-denied to see why delete_file was denied") {
		t.Fatalf("transcript %s", text)
	}
	if !strings.Contains(text, "5. read_file") || !strings.Contains(text, "DENY  #velocity-cap") || !strings.Contains(text, "6. delete_file") || !strings.Contains(text, "DENY  #deny-prod-delete") {
		t.Fatalf("order %s", text)
	}
	disk, err := os.ReadFile("../../testdata/demo-incident.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(disk) != string(incidentJSON) {
		t.Fatal("embedded incident drifted from testdata")
	}
	res, err := explain.Run(explain.Options{Store: st, LastDenied: true})
	if err != nil || res.Code != 0 {
		t.Fatalf("explain %+v err %v", res, err)
	}
	if !strings.Contains(res.Text, "Call: tools/call delete_file") || !strings.Contains(res.Text, "deny-prod-delete") || !strings.Contains(res.Text, "/prod/users.db") || !strings.Contains(res.Text, "[REPLAY - not live]") {
		t.Fatalf("last denied\n%s", res.Text)
	}
	rows, err := st.RecentAudits(40)
	if err != nil {
		t.Fatal(err)
	}
	var velocityID string
	for _, row := range rows {
		if row.RuleID == "velocity-cap" {
			velocityID = row.ID
		}
	}
	if velocityID == "" {
		t.Fatal("velocity cap row missing")
	}
	vel, err := explain.Run(explain.Options{Store: st, ID: velocityID})
	if err != nil || vel.Code != 0 || !strings.Contains(vel.Text, "velocity-cap") || !strings.Contains(vel.Text, "Limit: 14 calls / 30s") || !strings.Contains(vel.Text, "Got: 15") {
		t.Fatalf("velocity explain %+v err %v", vel, err)
	}
	events, err := st.Events(SessionID)
	if err != nil || len(events) < 6 {
		t.Fatalf("events %d err %v", len(events), err)
	}
}
