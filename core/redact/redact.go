// Package redact removes high-precision secrets and replaces values at JSON
// paths. It does not decide policy; the proxy calls it after evaluation.
package redact

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// DefaultClasses are the detectors enabled when a policy omits the class list.
var DefaultClasses = []string{
	"aws_access_key",
	"openai_api_key",
	"github_pat",
	"slack_token",
	"private_key",
	"jwt",
	"bearer_token",
}

// Hit is one replacement. The original secret is not retained.
type Hit struct {
	Path        string
	Class       string
	Replacement string
	Source      string
}

// Op replaces the value at Path with Replacement.
type Op struct {
	Path        string
	Class       string
	Replacement string
	RuleID      string
}

type detector struct {
	class       string
	re          *regexp.Regexp
	replacement string
}

var compiled map[string]detector

func init() {
	raw := map[string]string{
		"aws_access_key": `\bAKIA[0-9A-Z]{16}\b`,
		"openai_api_key": `\bsk-[A-Za-z0-9]{20,}\b`,
		"github_pat":     `\b(?:github_pat_[A-Za-z0-9_]{20,}|ghp_[A-Za-z0-9]{36})\b`,
		"slack_token":    `\bxox[baprs]-[A-Za-z0-9-]{10,}\b`,
		"private_key":    `-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )?PRIVATE KEY-----`,
		"jwt":            `\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`,
		"bearer_token":   `(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{16,}={0,2}`,
	}
	compiled = make(map[string]detector, len(raw))
	for class, pat := range raw {
		compiled[class] = detector{
			class:       class,
			re:          regexp.MustCompile(pat),
			replacement: "[REDACTED:" + class + "]",
		}
	}
}

// Known reports whether class is a built-in detector.
func Known(class string) bool {
	_, ok := compiled[class]
	return ok
}

// ApplyPaths replaces values on msg. Paths that start with $.arguments or $.uri
// are resolved under params, which is where MCP tool calls carry them.
// A missing path is skipped. msg is mutated.
func ApplyPaths(msg map[string]any, ops []Op) []Hit {
	var hits []Hit
	for _, op := range ops {
		segs, err := ParsePath(op.Path)
		if err != nil || len(segs) == 0 {
			continue
		}
		root := any(msg)
		walk := segs
		if segs[0].name == "arguments" || segs[0].name == "uri" {
			params, ok := msg["params"].(map[string]any)
			if !ok {
				continue
			}
			root = params
		}
		repl := op.Replacement
		if repl == "" {
			repl = "[REDACTED:" + op.Class + "]"
		}
		if !setPath(root, walk, repl) {
			continue
		}
		hits = append(hits, Hit{
			Path:        op.Path,
			Class:       op.Class,
			Replacement: repl,
			Source:      "rule:" + op.RuleID,
		})
	}
	return hits
}

// Scan replaces detector matches inside strings. classes selects detectors.
// v is mutated. The returned hits do not include the original text.
func Scan(v any, classes []string) []Hit {
	var dets []detector
	for _, class := range classes {
		if d, ok := compiled[class]; ok {
			dets = append(dets, d)
		}
	}
	if len(dets) == 0 {
		return nil
	}
	var hits []Hit
	walkScan(v, "$", dets, &hits)
	return hits
}

// ReplaceString scans one string. It is used for child-process stderr and
// upstream arguments before they are stored.
func ReplaceString(s string, classes []string) string {
	out := s
	for _, class := range classes {
		d, ok := compiled[class]
		if !ok {
			continue
		}
		out = d.re.ReplaceAllString(out, d.replacement)
	}
	return out
}

func walkScan(v any, path string, dets []detector, hits *[]Hit) {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			childPath := path + "." + k
			if s, ok := child.(string); ok {
				t[k] = scanString(s, childPath, dets, hits)
				continue
			}
			walkScan(child, childPath, dets, hits)
		}
	case []any:
		for i, child := range t {
			childPath := fmt.Sprintf("%s[%d]", path, i)
			if s, ok := child.(string); ok {
				t[i] = scanString(s, childPath, dets, hits)
				continue
			}
			walkScan(child, childPath, dets, hits)
		}
	}
}

func scanString(s, path string, dets []detector, hits *[]Hit) string {
	out := s
	for _, d := range dets {
		if !d.re.MatchString(out) {
			continue
		}
		next := d.re.ReplaceAllString(out, d.replacement)
		if next == out {
			continue
		}
		*hits = append(*hits, Hit{
			Path:        path,
			Class:       d.class,
			Replacement: d.replacement,
			Source:      "builtin:" + d.class,
		})
		out = next
	}
	return out
}

type seg struct {
	name    string
	index   int
	isIndex bool
	wild    bool
}

// ParsePath parses a subset of JSONPath: $.a.b, $.a[0], $.a.*.
func ParsePath(path string) ([]seg, error) {
	if path == "" || path[0] != '$' {
		return nil, fmt.Errorf("path %q must start with $", path)
	}
	rest := path[1:]
	var segs []seg
	for len(rest) > 0 {
		switch rest[0] {
		case '.':
			rest = rest[1:]
			if rest == "" {
				return nil, fmt.Errorf("path %q ends with a dot", path)
			}
			i := 0
			for i < len(rest) && rest[i] != '.' && rest[i] != '[' {
				i++
			}
			name := rest[:i]
			rest = rest[i:]
			if name == "" {
				return nil, fmt.Errorf("path %q has an empty field", path)
			}
			segs = append(segs, seg{name: name, index: -1, wild: name == "*"})
		case '[':
			end := strings.IndexByte(rest, ']')
			if end < 0 {
				return nil, fmt.Errorf("path %q has an unclosed index", path)
			}
			n, err := strconv.Atoi(rest[1:end])
			if err != nil || n < 0 {
				return nil, fmt.Errorf("path %q has a bad index", path)
			}
			segs = append(segs, seg{isIndex: true, index: n})
			rest = rest[end+1:]
		default:
			return nil, fmt.Errorf("path %q is not valid", path)
		}
	}
	if len(segs) == 0 {
		return nil, fmt.Errorf("path %q has no fields", path)
	}
	return segs, nil
}

// Lookup walks path from root. Wildcards are not returned as a single value.
func Lookup(root any, path string) (any, bool) {
	segs, err := ParsePath(path)
	if err != nil {
		return nil, false
	}
	cur := root
	for _, s := range segs {
		if s.wild {
			return nil, false
		}
		if s.isIndex {
			arr, ok := cur.([]any)
			if !ok || s.index >= len(arr) {
				return nil, false
			}
			cur = arr[s.index]
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		child, ok := m[s.name]
		if !ok {
			return nil, false
		}
		cur = child
	}
	return cur, true
}

func setPath(cur any, segs []seg, repl string) bool {
	if len(segs) == 0 {
		return false
	}
	s := segs[0]
	last := len(segs) == 1
	if s.wild {
		switch t := cur.(type) {
		case map[string]any:
			ok := false
			for k, child := range t {
				if last {
					t[k] = repl
					ok = true
					continue
				}
				if setPath(child, segs[1:], repl) {
					ok = true
				}
			}
			return ok
		case []any:
			ok := false
			for i, child := range t {
				if last {
					t[i] = repl
					ok = true
					continue
				}
				if setPath(child, segs[1:], repl) {
					ok = true
				}
			}
			return ok
		default:
			return false
		}
	}
	if s.isIndex {
		arr, ok := cur.([]any)
		if !ok || s.index < 0 || s.index >= len(arr) {
			return false
		}
		if last {
			arr[s.index] = repl
			return true
		}
		return setPath(arr[s.index], segs[1:], repl)
	}
	m, ok := cur.(map[string]any)
	if !ok {
		return false
	}
	child, exists := m[s.name]
	if !exists {
		return false
	}
	if last {
		m[s.name] = repl
		return true
	}
	return setPath(child, segs[1:], repl)
}
