package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyCheck(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"policy", "check", "--policy", filepath.Join("..", "..", "testdata", "policy.starter.yaml")}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("code %d stderr %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "ok cursor-dev-sandbox") || !strings.Contains(stdout.String(), "rules=5") {
		t.Fatalf("stdout %s", stdout.String())
	}
}

func TestHTTPRejectsPublicListen(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"proxy", "--transport", "http", "--listen", "0.0.0.0:8080",
		"--policy", filepath.Join("..", "..", "testdata", "policy.starter.yaml"),
		"--", "/usr/bin/true",
	}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "loopback") {
		t.Fatalf("code %d stderr %s", code, stderr.String())
	}
}

func TestRejectsUnknownTransport(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"proxy", "--transport", "websocket",
		"--policy", filepath.Join("..", "..", "testdata", "policy.starter.yaml"),
		"--", "/usr/bin/true",
	}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("code %d stderr %s", code, stderr.String())
	}
}

func TestPolicyTestExitCodes(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("version: 1\nrules:\n  - {id: bad-rule, reason: no, action: drop, match: {tool: shell}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"policy", "test", "--policy", bad, "--tool", "shell", "--args", "{}"}, &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "bad-rule") || !strings.Contains(stderr.String(), "deny | approve | redact | allow") {
		t.Fatalf("invalid code %d stderr %s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"policy", "test", "--policy", filepath.Join("..", "..", "testdata", "policy.starter.yaml"), "--tool", "echo", "--args", `{"text":"hi"}`}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "ALLOW") {
		t.Fatalf("allow code %d stdout %s stderr %s", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	old := filepath.Join(dir, "old.yaml")
	if err := os.WriteFile(old, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code = run([]string{"policy", "test", "--policy", filepath.Join("..", "..", "testdata", "policy.starter.yaml"), "--old-policy", old, "--tool", "shell", "--args", `{"command":"rm -rf /"}`}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stdout.String(), "DENY") {
		t.Fatalf("diff code %d stdout %s", code, stdout.String())
	}
}

func TestDemoThenExplain(t *testing.T) {
	db := filepath.Join(t.TempDir(), "flightgate.db")
	var stdout, stderr bytes.Buffer
	code := run([]string{"replay", "demo-incident", "--speed", "0", "--no-color", "--db", db}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "REPLAY - No live side effects") {
		t.Fatalf("demo code %d stdout %s stderr %s", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"explain", "--last-denied", "--db", db}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "Call: tools/call delete_file") || !strings.Contains(stdout.String(), "deny-prod-delete") || !strings.Contains(stdout.String(), "/prod/users.db") || !strings.Contains(stdout.String(), "DENY") {
		t.Fatalf("explain code %d stdout %s stderr %s", code, stdout.String(), stderr.String())
	}
}

func TestRejectsUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"nope"}, &stdout, &stderr); code != 2 {
		t.Fatalf("code %d", code)
	}
}

func TestNoProImport(t *testing.T) {
	root := moduleRoot(t)
	needle := "flightgate-" + "pro"
	for _, dir := range []string{filepath.Join(root, "core"), filepath.Join(root, "cmd", "flightgate")} {
		err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(b), needle) {
				t.Errorf("%s imports pro", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
