package redact

import (
	"strings"
	"testing"
)

func TestParsePathAndLookup(t *testing.T) {
	cases := []struct {
		path string
		ok   bool
	}{
		{"$.arguments.token", true},
		{"$.items[0].secret", true},
		{"$.rows.*.token", true},
		{"", false},
		{"arguments.token", false},
		{"$.", false},
		{"$.arguments.", false},
		{"$.items[", false},
		{"$.items[-1]", false},
		{"$.items[no]", false},
		{"$items", false},
		{"$", false},
	}
	for _, tc := range cases {
		_, err := ParsePath(tc.path)
		if tc.ok && err != nil {
			t.Fatalf("%s: %v", tc.path, err)
		}
		if !tc.ok && err == nil {
			t.Fatalf("%s parsed", tc.path)
		}
	}
	root := map[string]any{
		"items": []any{map[string]any{"secret": "keep", "note": "visible"}},
		"text":  "raw",
	}
	got, ok := Lookup(root, "$.items[0].secret")
	if !ok || got != "keep" {
		t.Fatalf("lookup %#v %v", got, ok)
	}
	if _, ok := Lookup(root, "$.missing"); ok {
		t.Fatal("missing path hit")
	}
	if _, ok := Lookup(root, "$.items.*.secret"); ok {
		t.Fatal("wildcard lookup returned a value")
	}
	if _, ok := Lookup(root, "$.text.nope"); ok {
		t.Fatal("walked through a string")
	}
	if _, ok := Lookup(root, "$.items[3]"); ok {
		t.Fatal("index past the array")
	}
}

func TestNestedArrayAndCustomReplacement(t *testing.T) {
	openai := "sk-" + strings.Repeat("a", 24)
	aws := "AKIAIOSFODNN7EXAMPLE"
	github := "ghp_" + strings.Repeat("b", 36)
	bearer := "Bearer " + strings.Repeat("c", 24)
	pem := "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
	note := strings.Repeat("operator-can-read-", 4)
	msg := map[string]any{
		"params": map[string]any{
			"arguments": map[string]any{
				"note": note,
				"items": []any{
					map[string]any{"token": github, "aws": aws},
					openai,
				},
				"headers": []any{bearer},
				"blob":    "prefix " + pem + " suffix",
			},
		},
	}
	hits := ApplyPaths(msg, []Op{{
		Path:        "$.arguments.items.*.token",
		Class:       "custom_regex",
		Replacement: "***",
		RuleID:      "custom",
	}})
	args := msg["params"].(map[string]any)["arguments"].(map[string]any)
	item := args["items"].([]any)[0].(map[string]any)
	if item["token"] != "***" || item["aws"] != aws || args["note"] != note {
		t.Fatalf("custom path %#v hits %+v", args, hits)
	}
	if len(hits) != 1 || hits[0].Class != "custom_regex" || hits[0].Replacement != "***" {
		t.Fatalf("hits %+v", hits)
	}
	scanned := Scan(msg, DefaultClasses)
	flat := flattenStrings(msg)
	for _, secret := range []string{openai, aws, github, bearer, "BEGIN RSA PRIVATE KEY"} {
		if strings.Contains(flat, secret) {
			t.Fatalf("%q remained after scan %s hits %+v", secret, flat, scanned)
		}
	}
	if !strings.Contains(flat, note) || !strings.Contains(flat, "***") {
		t.Fatalf("siblings lost %s", flat)
	}
	raw := ReplaceString("key "+aws+" and "+bearer, []string{"aws_access_key", "bearer_token", "not_a_class"})
	if strings.Contains(raw, aws) || strings.Contains(raw, bearer) || !strings.Contains(raw, "[REDACTED:aws_access_key]") {
		t.Fatalf("raw %s", raw)
	}
}

func TestRequestRedactionDoesNotTouchResponse(t *testing.T) {
	request := map[string]any{
		"params": map[string]any{"arguments": map[string]any{"api_key": "request-secret", "note": "keep-request"}},
	}
	response := map[string]any{
		"result": map[string]any{"content": "response-secret", "note": "keep-response"},
	}
	ApplyPaths(request, []Op{{Path: "$.arguments.api_key", Class: "custom_key", Replacement: "***", RuleID: "req"}})
	if response["result"].(map[string]any)["content"] != "response-secret" {
		t.Fatal("request redaction edited the response")
	}
	if request["params"].(map[string]any)["arguments"].(map[string]any)["note"] != "keep-request" {
		t.Fatal("request sibling changed")
	}
	ApplyPaths(response, []Op{{Path: "$.result.content", Class: "custom_key", Replacement: "***", RuleID: "resp"}})
	if request["params"].(map[string]any)["arguments"].(map[string]any)["api_key"] != "***" {
		t.Fatal("response redaction edited the request")
	}
	if response["result"].(map[string]any)["content"] != "***" || response["result"].(map[string]any)["note"] != "keep-response" {
		t.Fatalf("response %#v", response["result"])
	}
	if ApplyPaths(request, []Op{{Path: "$.nope", Class: "x", Replacement: "***"}}) != nil {
		t.Fatal("missing path reported a hit")
	}
	if ApplyPaths(request, []Op{{Path: "not-a-path", Class: "x"}}) != nil {
		t.Fatal("bad path reported a hit")
	}
}

func TestIndexAndEmptyScan(t *testing.T) {
	msg := map[string]any{"params": map[string]any{"arguments": map[string]any{"list": []any{"one", "two"}}}}
	hits := ApplyPaths(msg, []Op{{Path: "$.arguments.list[1]", Class: "custom_regex", Replacement: "***", RuleID: "idx"}})
	list := msg["params"].(map[string]any)["arguments"].(map[string]any)["list"].([]any)
	if list[0] != "one" || list[1] != "***" || len(hits) != 1 {
		t.Fatalf("list %#v hits %+v", list, hits)
	}
	if Scan(msg, nil) != nil || Scan(msg, []string{"not_a_class"}) != nil {
		t.Fatal("empty class list scanned")
	}
	if ReplaceString("plain", nil) != "plain" {
		t.Fatal("replace changed a plain string")
	}
}
