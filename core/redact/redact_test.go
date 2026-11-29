package redact

import "testing"

func TestScanKeepsSurroundingText(t *testing.T) {
	token := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	msg := map[string]any{
		"params": map[string]any{
			"arguments": map[string]any{
				"text": "token " + token + " end",
			},
		},
	}
	hits := Scan(msg, DefaultClasses)
	got := msg["params"].(map[string]any)["arguments"].(map[string]any)["text"].(string)
	if got != "token [REDACTED:github_pat] end" {
		t.Fatalf("got %q", got)
	}
	if len(hits) != 1 || hits[0].Class != "github_pat" {
		t.Fatalf("hits %+v", hits)
	}
	if testingContainsSecret(got, token) {
		t.Fatal("secret remained")
	}
}

func testingContainsSecret(got, token string) bool {
	return len(token) > 0 && len(got) > 0 && (got == token || len(got) > len(token) && (contains(got, token)))
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && (s == sub || len(s) > 0 && (indexOf(s, sub) >= 0)))
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestApplyArgumentsPath(t *testing.T) {
	msg := map[string]any{
		"jsonrpc": "2.0",
		"method":  "tools/call",
		"params": map[string]any{
			"name": "github_create",
			"arguments": map[string]any{
				"token": "super-secret",
				"title": "hi",
			},
		},
	}
	hits := ApplyPaths(msg, []Op{{
		Path:        "$.arguments.token",
		Class:       "github_pat",
		Replacement: "[REDACTED:github_pat]",
		RuleID:      "redact-github-token-arg",
	}})
	args := msg["params"].(map[string]any)["arguments"].(map[string]any)
	if args["token"] != "[REDACTED:github_pat]" || args["title"] != "hi" {
		t.Fatalf("args %#v", args)
	}
	if len(hits) != 1 || hits[0].Source != "rule:redact-github-token-arg" {
		t.Fatalf("hits %+v", hits)
	}
}

func TestPrivateKeyAndAWS(t *testing.T) {
	pem := "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
	text := "key AKIAIOSFODNN7EXAMPLE and " + pem
	out := ReplaceString(text, DefaultClasses)
	if indexOf(out, "AKIAIOSFODNN7EXAMPLE") >= 0 || indexOf(out, "BEGIN PRIVATE KEY") >= 0 {
		t.Fatalf("leftover secret in %q", out)
	}
}
