package blastradius

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestAllowIsImmediate(t *testing.T) {
	start := time.Now()
	rep := Analyze(context.Background(), Input{Action: "allow", Tool: "read_file", Args: map[string]any{"path": "a"}})
	if rep.Status != "skipped" {
		t.Fatalf("%+v", rep)
	}
	if time.Since(start) > 20*time.Millisecond {
		t.Fatalf("allow took %s", time.Since(start))
	}
	if Needed("redact", "delete_file") || !Needed("approve", "read_file") || !Needed("deny", "delete_file") {
		t.Fatal("needed")
	}
}

func TestTimeoutAndFilesystemAndHTTP(t *testing.T) {
	start := time.Now()
	rep := Analyze(context.Background(), Input{
		Action: "deny", Tool: "delete_file", Stall: 5 * time.Second,
		Args: map[string]any{"path": "x"}, Root: t.TempDir(),
	})
	if rep.Status != "timeout" || time.Since(start) > 3*time.Second {
		t.Fatalf("%+v after %s", rep, time.Since(start))
	}

	root := t.TempDir()
	target := filepath.Join(root, "users.db")
	if err := os.WriteFile(target, []byte("rows"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("import \"users.db\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := Analyze(context.Background(), Input{
		Action: "approve", Tool: "delete_file", Root: root,
		Args: map[string]any{"path": "users.db"},
	})
	if fs.Status != "ok" || fs.Kind != "filesystem" || fs.Dependents < 1 || fs.FileBytes != 4 {
		t.Fatalf("%+v", fs)
	}

	httpRep := Analyze(context.Background(), Input{
		Action: "deny", Tool: "http_post",
		Args: map[string]any{"url": "https://payments.example.com/production/charge"},
	})
	if !httpRep.Production || httpRep.Environment != "production" {
		t.Fatalf("%+v", httpRep)
	}
	local := Analyze(context.Background(), Input{
		Action: "approve", Tool: "fetch",
		Args: map[string]any{"url": "http://localhost:8080/staging"},
	})
	if local.Production || local.Environment != "local" {
		t.Fatalf("%+v", local)
	}
}

func TestSQLCountRollsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.db")
	db, err := sql.Open("sqlite", "file:"+path+"?mode=rwc")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE items (id INTEGER); INSERT INTO items (id) VALUES (1), (2);`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	rep := Analyze(context.Background(), Input{
		Action: "approve", Tool: "execute_sql", SQLDSN: path,
		Args: map[string]any{"statement": "DELETE FROM items WHERE id = 1"},
	})
	if rep.Status != "ok" || rep.AffectedRows != 1 {
		t.Fatalf("%+v", rep)
	}
	db, err = sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM items`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("rows %d err %v", n, err)
	}
	drop := Analyze(context.Background(), Input{
		Action: "deny", Tool: "execute_sql", SQLDSN: path,
		Args: map[string]any{"sql": "DROP TABLE items"},
	})
	if drop.Status != "ok" || !strings.Contains(drop.Summary, "not executed") {
		t.Fatalf("%+v", drop)
	}
}
