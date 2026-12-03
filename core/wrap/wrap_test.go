package wrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWrapUnwrapRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcp.json")
	original := []byte("{\n  \"mcpServers\": {\n    \"fs\": {\n      \"command\": \"npx\",\n      \"args\": [\"-y\", \"server\"]\n    },\n    \"skip\": {\n      \"command\": \"true\",\n      \"args\": []\n    }\n  }\n}\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Wrap(path, filepath.Join(dir, "policy.yaml"), false, []string{"fs"}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if !strings.Contains(text, `"command": "flightgate"`) || !strings.Contains(text, `"proxy"`) || !strings.Contains(text, "policy.yaml") {
		t.Fatalf("wrapped %s", text)
	}
	if !strings.Contains(text, `"command": "true"`) {
		t.Fatalf("unselected server changed %s", text)
	}
	if err := Unwrap(path); err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != string(original) {
		t.Fatalf("restored %s", restored)
	}
}
