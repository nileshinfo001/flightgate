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
