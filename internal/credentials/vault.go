// Package credentials swaps synthetic placeholders for real secrets in memory.
// It does not install a certificate authority or intercept TLS.
package credentials

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/nileshmishra/flightgate/core/policy"
)

// Vault holds secrets for one process. The child environment receives placeholders only.
type Vault struct {
	items []item
}

type item struct {
	id          string
	env         string
	placeholder string
	secret      string
	tools       map[string]bool
	header      string
}

// Load reads secrets from the environment or an optional .env file.
// Error text never includes the secret value.
func Load(specs []policy.Credential, environ []string) (*Vault, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	env := parseEnviron(environ)
	v := &Vault{}
	seen := map[string]bool{}
	for _, spec := range specs {
		if spec.ID == "" || spec.Env == "" {
			return nil, fmt.Errorf("credential %q needs an id and an env name", spec.ID)
		}
		if seen[spec.ID] {
			return nil, fmt.Errorf("duplicate credential id %q", spec.ID)
		}
		seen[spec.ID] = true
		secret := env[spec.Env]
		if spec.File != "" {
			fileVal, ok, err := valueFromFile(spec.File, spec.Env)
			if err != nil {
				return nil, fmt.Errorf("credential %q: %w", spec.ID, err)
			}
			if ok {
				secret = fileVal
			}
		}
		tools := map[string]bool{}
		for _, t := range spec.Tools {
			tools[t] = true
		}
		v.items = append(v.items, item{
			id:          spec.ID,
			env:         spec.Env,
			placeholder: placeholder(spec.ID),
			secret:      secret,
			tools:       tools,
			header:      spec.Header,
		})
	}
	return v, nil
}

// Placeholder is the synthetic token for id.
func Placeholder(id string) string { return placeholder(id) }

func placeholder(id string) string {
	var b strings.Builder
	b.WriteString("fg_tok_")
	for _, r := range strings.ToLower(id) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// ChildEnv copies environ and replaces each configured secret with its placeholder.
func (v *Vault) ChildEnv(environ []string) []string {
	if v == nil {
		return append([]string{}, environ...)
	}
	out := append([]string{}, environ...)
	for _, it := range v.items {
		prefix := it.env + "="
		found := false
		for i, kv := range out {
			if strings.HasPrefix(kv, prefix) {
				out[i] = prefix + it.placeholder
				found = true
			}
		}
		if !found {
			out = append(out, prefix+it.placeholder)
		}
	}
	return out
}

// Eligible reports whether a stdio tool may receive real secrets after an allow or approve.
func (v *Vault) Eligible(tool string) bool {
	if v == nil || tool == "" {
		return false
	}
	for _, it := range v.items {
		if it.tools[tool] && it.secret != "" {
			return true
		}
	}
	return false
}

// Inject replaces placeholders with secrets for tools listed on the credential.
// Other tools are returned unchanged.
func (v *Vault) Inject(payload []byte, tool string) []byte {
	if v == nil || !v.Eligible(tool) {
		return payload
	}
	s := string(payload)
	for _, it := range v.items {
		if it.secret == "" || !it.tools[tool] {
			continue
		}
		s = strings.ReplaceAll(s, it.placeholder, it.secret)
	}
	return []byte(s)
}

// Scrub replaces every known secret with its placeholder.
func (v *Vault) Scrub(payload []byte) []byte {
	if v == nil || len(payload) == 0 {
		return payload
	}
	s := string(payload)
	for _, it := range v.items {
		if it.secret == "" {
			continue
		}
		s = strings.ReplaceAll(s, it.secret, it.placeholder)
	}
	return []byte(s)
}

// PostSwapped sends an allowed outbound HTTP request.
// Placeholders in the body and in configured headers are swapped in memory.
// The response body is scrubbed before it is returned. A call that was not
// allowed is not sent. The client uses the default TLS stack and installs no CA.
func PostSwapped(ctx context.Context, v *Vault, endpoint string, header http.Header, body []byte, allowed bool) ([]byte, error) {
	if !allowed {
		return nil, fmt.Errorf("refusing credential injection: call was not allowed")
	}
	payload := body
	hdr := header.Clone()
	if hdr == nil {
		hdr = http.Header{}
	}
	if v != nil {
		payload = v.injectAll(body)
		for key, vals := range hdr {
			if !v.headerEligible(key) {
				continue
			}
			for i, val := range vals {
				hdr[key][i] = string(v.injectAll([]byte(val)))
			}
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header = hdr
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if v != nil {
		got = v.Scrub(got)
	}
	if resp.StatusCode >= 400 {
		return got, fmt.Errorf("upstream HTTP status %d", resp.StatusCode)
	}
	return got, nil
}

func (v *Vault) injectAll(payload []byte) []byte {
	s := string(payload)
	for _, it := range v.items {
		if it.secret == "" {
			continue
		}
		s = strings.ReplaceAll(s, it.placeholder, it.secret)
	}
	return []byte(s)
}

func (v *Vault) headerEligible(name string) bool {
	for _, it := range v.items {
		if it.header != "" && strings.EqualFold(it.header, name) {
			return true
		}
	}
	return false
}

func parseEnviron(environ []string) map[string]string {
	out := map[string]string{}
	for _, kv := range environ {
		k, val, ok := strings.Cut(kv, "=")
		if ok {
			out[k] = val
		}
	}
	return out
}

func valueFromFile(path, key string) (string, bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false, fmt.Errorf("cannot read env file")
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, val, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}
		return val, true, nil
	}
	return "", false, nil
}
