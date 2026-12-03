package redact

import (
	"strings"
	"testing"
)

func TestBuiltinPatternsInNestedValues(t *testing.T) {
	openai := "sk-" + strings.Repeat("a", 24)
	aws := "AKIAIOSFODNN7EXAMPLE"
	github := "ghp_" + strings.Repeat("b", 36)
	bearer := "Bearer " + strings.Repeat("c", 24)
	pem := "-----BEGIN PRIVATE KEY-----\nline\n-----END PRIVATE KEY-----"
	jwt := "eyJaaaaaaaa.bbbbbbbb.cccccccc"
	slack := "xoxb-1234567890abcd"
	msg := map[string]any{
		"params": map[string]any{
			"arguments": map[string]any{
				"text": openai,
				"nested": map[string]any{
					"aws": aws,
					"list": []any{
						"prefix " + github + " suffix",
						map[string]any{"auth": bearer, "slack": slack},
					},
				},
				"pem": pem,
				"jwt": jwt,
			},
		},
	}
	hits := Scan(msg, DefaultClasses)
	flat := flattenStrings(msg)
	for _, secret := range []string{openai, aws, github, bearer, "BEGIN PRIVATE KEY", jwt, slack} {
		if strings.Contains(flat, secret) {
			t.Fatalf("secret %q remained in %s", secret, flat)
		}
	}
	want := map[string]bool{
		"openai_api_key": false,
		"aws_access_key": false,
		"github_pat":     false,
		"bearer_token":   false,
		"private_key":    false,
		"jwt":            false,
		"slack_token":    false,
	}
	for _, hit := range hits {
		if _, ok := want[hit.Class]; ok {
			want[hit.Class] = true
		}
	}
	for class, seen := range want {
		if !seen {
			t.Fatalf("missing class %s in %+v", class, hits)
		}
	}
	if !strings.Contains(flat, "[REDACTED:openai_api_key]") || !strings.Contains(flat, "[REDACTED:github_pat]") {
		t.Fatalf("replacements missing in %s", flat)
	}
}

func TestCustomPathReplacementLeavesSiblings(t *testing.T) {
	note := strings.Repeat("visible-", 12)
	msg := map[string]any{
		"params": map[string]any{
			"arguments": map[string]any{
				"api_key": "custom-secret-value",
				"note":    note,
				"meta":    map[string]any{"keep": "yes"},
			},
		},
	}
	hits := ApplyPaths(msg, []Op{{
		Path:        "$.arguments.api_key",
		Class:       "custom_key",
		Replacement: "***",
		RuleID:      "redact-custom",
	}})
	args := msg["params"].(map[string]any)["arguments"].(map[string]any)
	if args["api_key"] != "***" || args["note"] != note {
		t.Fatalf("args %#v", args)
	}
	if args["meta"].(map[string]any)["keep"] != "yes" {
		t.Fatalf("nested sibling %#v", args["meta"])
	}
	if len(hits) != 1 || hits[0].Replacement != "***" {
		t.Fatalf("hits %+v", hits)
	}
}

func flattenStrings(v any) string {
	var b strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		case string:
			b.WriteString(t)
			b.WriteByte('\n')
		}
	}
	walk(v)
	return b.String()
}
