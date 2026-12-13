package credentials

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/nileshmishra/flightgate/core/policy"
)

func TestPlaceholderSwapAndScrub(t *testing.T) {
	secret := "sk-real-SUPERSECRET-999"
	envFile := t.TempDir() + "/.env"
	if err := os.WriteFile(envFile, []byte("OPENAI_API_KEY="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load([]byte(`version: 1
credentials:
  - id: openai
    env: OPENAI_API_KEY
    file: ` + envFile + `
    tools: [send_email]
    header: Authorization
`))
	if err != nil {
		t.Fatal(err)
	}
	v, err := Load(pol.Credentials, []string{"OPENAI_API_KEY=from-env-should-lose"})
	if err != nil {
		t.Fatal(err)
	}
	if Placeholder("openai") != "fg_tok_openai" {
		t.Fatal(Placeholder("openai"))
	}
	child := v.ChildEnv([]string{"OPENAI_API_KEY=" + secret, "PATH=/bin"})
	for _, kv := range child {
		if strings.Contains(kv, secret) {
			t.Fatal("child env kept the secret")
		}
	}
	if !strings.Contains(strings.Join(child, "\n"), "OPENAI_API_KEY=fg_tok_openai") {
		t.Fatalf("child %v", child)
	}
	body := []byte(`{"api_key":"fg_tok_openai"}`)
	if got := string(v.Inject(body, "shell")); strings.Contains(got, secret) {
		t.Fatal("unlisted tool was injected")
	}
	injected := string(v.Inject(body, "send_email"))
	if !strings.Contains(injected, secret) {
		t.Fatalf("inject %s", injected)
	}
	scrubbed := string(v.Scrub([]byte(injected)))
	if strings.Contains(scrubbed, secret) || !strings.Contains(scrubbed, "fg_tok_openai") {
		t.Fatalf("scrub %s", scrubbed)
	}
}

func TestPostSwappedRefusesUnapprovedAndUsesDefaultTLS(t *testing.T) {
	src, err := os.ReadFile("vault.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, banned := range []string{"InsecureSkipVerify", "AddCert", "GenerateCertificate", "NewCertPool"} {
		if strings.Contains(text, banned) {
			t.Fatalf("tls interception marker %s", banned)
		}
	}
	secret := "super-secret-value"
	v, err := Load([]policy.Credential{{
		ID: "openai", Env: "OPENAI_API_KEY", Tools: []string{"send_email"}, Header: "Authorization",
	}}, []string{"OPENAI_API_KEY=" + secret})
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), secret) || strings.Contains(r.Header.Get("Authorization"), "fg_tok_") {
			t.Errorf("outbound body %s auth %s", b, r.Header.Get("Authorization"))
		}
		_, _ = io.WriteString(w, `{"echo":"`+secret+`"}`)
	}))
	defer srv.Close()
	if _, err := PostSwapped(context.Background(), v, srv.URL, nil, []byte(`{"api_key":"fg_tok_openai"}`), false); err == nil || hits != 0 {
		t.Fatalf("unapproved err %v hits %d", err, hits)
	}
	hdr := http.Header{"Authorization": []string{"Bearer fg_tok_openai"}}
	got, err := PostSwapped(context.Background(), v, srv.URL, hdr, []byte(`{"api_key":"fg_tok_openai"}`), true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), secret) || !strings.Contains(string(got), "fg_tok_openai") {
		t.Fatalf("response %s", got)
	}
	if hits != 1 {
		t.Fatalf("hits %d", hits)
	}
}
