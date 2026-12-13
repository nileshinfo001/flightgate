// Package policy loads a FlightGate policy file and evaluates it.
// Severity is deny, then approve, then redact, then allow. Every match is kept.
// An allow rule does not override a deny; narrow the deny match instead.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/nileshmishra/flightgate/core/redact"
	"gopkg.in/yaml.v3"
)

// Action is the gate a rule asks for.
type Action string

const (
	ActionAllow   Action = "allow"
	ActionDeny    Action = "deny"
	ActionRedact  Action = "redact"
	ActionApprove Action = "approve"
)

// Severity orders actions. Higher values win.
func Severity(a Action) int {
	switch a {
	case ActionAllow:
		return 10
	case ActionRedact:
		return 20
	case ActionApprove:
		return 30
	case ActionDeny:
		return 40
	default:
		return 0
	}
}

// Policy is a validated policy file.
type Policy struct {
	Version     int
	Name        string
	Description string
	Defaults    Defaults
	Rules       []Rule
	Credentials []Credential
	Blast       BlastConfig
}

// Credential names an environment secret that the proxy may swap after an allow or approve.
// The child process receives Placeholder fg_tok_<id>, never the raw value.
type Credential struct {
	ID     string
	Env    string
	File   string
	Tools  []string
	Header string
}

// BlastConfig points the blast-radius preview at a workspace and an optional read-only SQL DSN.
type BlastConfig struct {
	Workspace string
	SQLDSN    string
}

// Defaults apply when no rule matches, plus the built-in secret scan.
type Defaults struct {
	OnMatchMiss      map[string]Action
	OnInvalidMessage Action
	SecretScan       SecretScan
	// Mode is "enforce" or "audit". Audit evaluates and records without blocking.
	Mode string
}

// SecretScan is the built-in detector pass. Scope trace_and_wire is the only
// accepted value: stored bytes are the bytes that were forwarded.
type SecretScan struct {
	Enabled bool
	Scope   string
	Classes []string
}

// VelocitySpec caps how many matching calls may pass in a window.
// The caller counts calls. Evaluate only compares the count it is given.
type VelocitySpec struct {
	Limit         int
	WindowSeconds int
}

// Rule is one user rule. File order is audit order, not precedence.
type Rule struct {
	ID       string
	Name     string
	Reason   string
	Phase    string
	Action   Action
	Match    Match
	Redact   []RedactSpec
	Approve  *ApproveSpec
	Velocity *VelocitySpec
}

// DisplayName is the human label, falling back to the id.
func (r Rule) DisplayName() string {
	if strings.TrimSpace(r.Name) != "" {
		return r.Name
	}
	return r.ID
}

// Audit reports whether the file asks for shadow mode.
func (p *Policy) Audit() bool {
	return p != nil && p.Defaults.Mode == "audit"
}

// RedactSpec replaces one JSON path.
type RedactSpec struct {
	Path        string
	Class       string
	Replacement string
}

// ApproveSpec waits for a local decision before a matching call is forwarded.
type ApproveSpec struct {
	TimeoutMs int
	OnTimeout Action
	Hook      *Hook
}

// Hook is an optional local command. Exit 0 approves. Anything else denies.
type Hook struct {
	Command string
	Args    []string
}

// Match is an AND of its fields. Any is one OR group and does not nest.
type Match struct {
	Direction string
	Method    []string
	Tool      *Matcher
	URI       *Matcher
	Arguments map[string]Matcher
	JSON      []JSONCond
	Any       []Match
}

// JSONCond matches a value at a JSON path inside the policy document.
type JSONCond struct {
	Path    string
	Matcher Matcher
}

// Matcher compares one string value.
type Matcher struct {
	Eq       *string
	Glob     *string
	Regex    *regexp.Regexp
	In       []string
	Exists   *bool
	Contains *string
	Not      *Matcher
}

// Hash is the SHA-256 of the exact policy file bytes.
func Hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// LoadFile reads and validates a policy file.
func LoadFile(path string) (*Policy, []byte, error) {
	b, err := osReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	p, err := Load(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, b, nil
}

// Load validates policy YAML.
func Load(b []byte) (*Policy, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	if len(doc.Content) == 0 {
		return nil, fmt.Errorf("empty policy")
	}
	root, err := mapping(doc.Content[0])
	if err != nil {
		return nil, err
	}
	if err := allowKeys(root, "version", "name", "description", "defaults", "rules", "credentials", "blast"); err != nil {
		return nil, err
	}
	p := &Policy{
		Defaults: defaultDefaults(),
	}
	if n, ok := root["version"]; ok {
		v, err := intVal(n)
		if err != nil {
			return nil, err
		}
		if v != 1 {
			return nil, fmt.Errorf("line %d: version must be 1", n.Line)
		}
		p.Version = v
	} else {
		return nil, fmt.Errorf("version is required")
	}
	if n, ok := root["name"]; ok {
		s, err := scalar(n)
		if err != nil {
			return nil, err
		}
		p.Name = s
	}
	if n, ok := root["description"]; ok {
		s, err := scalar(n)
		if err != nil {
			return nil, err
		}
		p.Description = s
	}
	if n, ok := root["defaults"]; ok {
		d, err := parseDefaults(n, p.Defaults)
		if err != nil {
			return nil, err
		}
		p.Defaults = d
	}
	if n, ok := root["rules"]; ok {
		rules, err := parseRules(n)
		if err != nil {
			return nil, err
		}
		p.Rules = rules
	}
	if n, ok := root["credentials"]; ok {
		creds, err := parseCredentials(n)
		if err != nil {
			return nil, err
		}
		p.Credentials = creds
	}
	if n, ok := root["blast"]; ok {
		blast, err := parseBlast(n)
		if err != nil {
			return nil, err
		}
		p.Blast = blast
	}
	seen := map[string]int{}
	for _, r := range p.Rules {
		if prev, ok := seen[r.ID]; ok {
			return nil, fmt.Errorf("duplicate rule id %q (also at rule %d)", r.ID, prev)
		}
		seen[r.ID] = 1
	}
	return p, nil
}

func defaultDefaults() Defaults {
	return Defaults{
		OnMatchMiss: map[string]Action{
			"tools_call":     ActionAllow,
			"resources_read": ActionAllow,
			"prompts_get":    ActionAllow,
			"sampling":       ActionAllow,
			"other":          ActionAllow,
		},
		OnInvalidMessage: ActionDeny,
		Mode:             "enforce",
		SecretScan: SecretScan{
			Enabled: true,
			Scope:   "trace_and_wire",
			Classes: append([]string(nil), redact.DefaultClasses...),
		},
	}
}

func parseDefaults(n *yaml.Node, base Defaults) (Defaults, error) {
	m, err := mapping(n)
	if err != nil {
		return Defaults{}, err
	}
	if err := allowKeys(m, "on_match_miss", "on_invalid_message", "secret_scan", "mode"); err != nil {
		return Defaults{}, err
	}
	if child, ok := m["on_match_miss"]; ok {
		mm, err := mapping(child)
		if err != nil {
			return Defaults{}, err
		}
		if err := allowKeys(mm, "tools_call", "resources_read", "prompts_get", "sampling", "other"); err != nil {
			return Defaults{}, err
		}
		for k, v := range mm {
			a, err := actionVal(v)
			if err != nil {
				return Defaults{}, err
			}
			base.OnMatchMiss[k] = a
		}
	}
	if child, ok := m["on_invalid_message"]; ok {
		a, err := actionVal(child)
		if err != nil {
			return Defaults{}, err
		}
		if a != ActionDeny && a != ActionAllow {
			return Defaults{}, fmt.Errorf("line %d: on_invalid_message must be allow or deny", child.Line)
		}
		base.OnInvalidMessage = a
	}
	if child, ok := m["mode"]; ok {
		s, err := scalar(child)
		if err != nil {
			return Defaults{}, err
		}
		switch s {
		case "enforce", "audit":
			base.Mode = s
		default:
			return Defaults{}, fmt.Errorf("line %d: mode must be enforce or audit", child.Line)
		}
	}
	if child, ok := m["secret_scan"]; ok {
		scan, err := parseScan(child, base.SecretScan)
		if err != nil {
			return Defaults{}, err
		}
		base.SecretScan = scan
	}
	return base, nil
}

func parseScan(n *yaml.Node, base SecretScan) (SecretScan, error) {
	m, err := mapping(n)
	if err != nil {
		return SecretScan{}, err
	}
	if err := allowKeys(m, "enabled", "scope", "classes"); err != nil {
		return SecretScan{}, err
	}
	if child, ok := m["enabled"]; ok {
		b, err := boolVal(child)
		if err != nil {
			return SecretScan{}, err
		}
		base.Enabled = b
	}
	if child, ok := m["scope"]; ok {
		s, err := scalar(child)
		if err != nil {
			return SecretScan{}, err
		}
		if s != "trace_and_wire" {
			return SecretScan{}, fmt.Errorf("line %d: secret_scan.scope must be trace_and_wire", child.Line)
		}
		base.Scope = s
	}
	if child, ok := m["classes"]; ok {
		list, err := stringList(child)
		if err != nil {
			return SecretScan{}, err
		}
		if len(list) == 0 {
			return SecretScan{}, fmt.Errorf("line %d: secret_scan.classes is empty; set enabled: false to turn scanning off", child.Line)
		}
		for _, class := range list {
			if !redact.Known(class) {
				return SecretScan{}, fmt.Errorf("line %d: unknown secret class %q", child.Line, class)
			}
		}
		base.Classes = list
	}
	if !base.Enabled {
		base.Classes = nil
	}
	return base, nil
}

func parseRules(n *yaml.Node) ([]Rule, error) {
	items, err := sequence(n)
	if err != nil {
		return nil, err
	}
	rules := make([]Rule, 0, len(items))
	for _, item := range items {
		m, err := mapping(item)
		if err != nil {
			return nil, err
		}
		if err := allowKeys(m, "id", "name", "reason", "phase", "on", "action", "match", "redact", "approve", "velocity"); err != nil {
			return nil, fmt.Errorf("line %d: %w", item.Line, err)
		}
		r := Rule{Phase: "request"}
		if child, ok := m["id"]; ok {
			s, err := scalar(child)
			if err != nil || strings.TrimSpace(s) == "" {
				return nil, fmt.Errorf("line %d: rule id is required", item.Line)
			}
			r.ID = s
		} else {
			return nil, fmt.Errorf("line %d: rule id is required", item.Line)
		}
		if child, ok := m["reason"]; ok {
			s, err := scalar(child)
			if err != nil || strings.TrimSpace(s) == "" {
				return nil, fmt.Errorf("line %d: rule %s: reason is required", item.Line, r.ID)
			}
			r.Reason = s
		} else {
			return nil, fmt.Errorf("line %d: rule %s: reason is required", item.Line, r.ID)
		}
		if child, ok := m["name"]; ok {
			s, err := scalar(child)
			if err != nil || strings.TrimSpace(s) == "" {
				return nil, fmt.Errorf("line %d: rule %s: name must be a non-empty string", item.Line, r.ID)
			}
			r.Name = s
		}
		phaseSeen := false
		if child, ok := m["phase"]; ok {
			s, err := parsePhase(child, r.ID)
			if err != nil {
				return nil, err
			}
			r.Phase = s
			phaseSeen = true
		}
		if child, ok := m["on"]; ok {
			s, err := parsePhase(child, r.ID)
			if err != nil {
				return nil, err
			}
			if phaseSeen && s != r.Phase {
				return nil, fmt.Errorf("line %d: rule %s: on and phase disagree", child.Line, r.ID)
			}
			r.Phase = s
		}
		if child, ok := m["action"]; ok {
			a, err := actionVal(child)
			if err != nil {
				return nil, fmt.Errorf("rule %s: %w", r.ID, err)
			}
			r.Action = a
		} else {
			return nil, fmt.Errorf("line %d: rule %s: action is required", item.Line, r.ID)
		}
		if child, ok := m["match"]; ok {
			match, err := parseMatch(child, true)
			if err != nil {
				return nil, fmt.Errorf("rule %s: %w", r.ID, err)
			}
			r.Match = match
		} else {
			return nil, fmt.Errorf("line %d: rule %s: match is required", item.Line, r.ID)
		}
		if emptyMatch(r.Match) {
			return nil, fmt.Errorf("rule %s: match must set at least one condition", r.ID)
		}
		if child, ok := m["redact"]; ok {
			specs, err := parseRedacts(child)
			if err != nil {
				return nil, fmt.Errorf("rule %s: %w", r.ID, err)
			}
			r.Redact = specs
		}
		if r.Action == ActionRedact && len(r.Redact) == 0 {
			return nil, fmt.Errorf("rule %s: redact action requires a redact list", r.ID)
		}
		if child, ok := m["approve"]; ok {
			if r.Action != ActionApprove {
				return nil, fmt.Errorf("rule %s: approve block is only valid when action is approve", r.ID)
			}
			spec, err := parseApprove(child)
			if err != nil {
				return nil, fmt.Errorf("rule %s: %w", r.ID, err)
			}
			r.Approve = spec
		}
		if r.Action == ActionApprove && r.Approve == nil {
			r.Approve = &ApproveSpec{TimeoutMs: 120000, OnTimeout: ActionDeny}
		}
		if child, ok := m["velocity"]; ok {
			spec, err := parseVelocity(child, r.ID)
			if err != nil {
				return nil, err
			}
			if r.Action != ActionDeny {
				return nil, fmt.Errorf("line %d: rule %s: velocity requires action deny", child.Line, r.ID)
			}
			r.Velocity = spec
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func parseRedacts(n *yaml.Node) ([]RedactSpec, error) {
	items, err := sequence(n)
	if err != nil {
		return nil, err
	}
	out := make([]RedactSpec, 0, len(items))
	for _, item := range items {
		m, err := mapping(item)
		if err != nil {
			return nil, err
		}
		if err := allowKeys(m, "path", "class", "replacement"); err != nil {
			return nil, err
		}
		spec := RedactSpec{}
		if child, ok := m["path"]; ok {
			s, err := scalar(child)
			if err != nil {
				return nil, err
			}
			if _, err := redact.ParsePath(s); err != nil {
				return nil, fmt.Errorf("line %d: %w", child.Line, err)
			}
			spec.Path = s
		} else {
			return nil, fmt.Errorf("line %d: redact.path is required", item.Line)
		}
		if child, ok := m["class"]; ok {
			s, err := scalar(child)
			if err != nil {
				return nil, err
			}
			spec.Class = s
		} else {
			return nil, fmt.Errorf("line %d: redact.class is required", item.Line)
		}
		if child, ok := m["replacement"]; ok {
			s, err := scalar(child)
			if err != nil {
				return nil, err
			}
			spec.Replacement = s
		} else {
			spec.Replacement = "[REDACTED:" + spec.Class + "]"
		}
		out = append(out, spec)
	}
	return out, nil
}

func parseApprove(n *yaml.Node) (*ApproveSpec, error) {
	m, err := mapping(n)
	if err != nil {
		return nil, err
	}
	if err := allowKeys(m, "timeout_ms", "on_timeout", "hook"); err != nil {
		return nil, err
	}
	spec := &ApproveSpec{TimeoutMs: 120000, OnTimeout: ActionDeny}
	if child, ok := m["timeout_ms"]; ok {
		v, err := intVal(child)
		if err != nil {
			return nil, err
		}
		if v <= 0 {
			return nil, fmt.Errorf("line %d: timeout_ms must be positive", child.Line)
		}
		spec.TimeoutMs = v
	}
	if child, ok := m["on_timeout"]; ok {
		a, err := actionVal(child)
		if err != nil {
			return nil, err
		}
		if a != ActionDeny && a != ActionAllow {
			return nil, fmt.Errorf("line %d: on_timeout must be allow or deny", child.Line)
		}
		spec.OnTimeout = a
	}
	if child, ok := m["hook"]; ok {
		hook, err := parseHook(child)
		if err != nil {
			return nil, err
		}
		spec.Hook = hook
	}
	return spec, nil
}

func parseHook(n *yaml.Node) (*Hook, error) {
	m, err := mapping(n)
	if err != nil {
		return nil, err
	}
	if err := allowKeys(m, "command", "args"); err != nil {
		return nil, err
	}
	h := &Hook{}
	if child, ok := m["command"]; ok {
		s, err := scalar(child)
		if err != nil || strings.TrimSpace(s) == "" {
			return nil, fmt.Errorf("line %d: hook.command is required", n.Line)
		}
		h.Command = s
	} else {
		return nil, fmt.Errorf("line %d: hook.command is required", n.Line)
	}
	if child, ok := m["args"]; ok {
		list, err := stringList(child)
		if err != nil {
			return nil, err
		}
		h.Args = list
	}
	return h, nil
}

func parseMatch(n *yaml.Node, allowAny bool) (Match, error) {
	m, err := mapping(n)
	if err != nil {
		return Match{}, err
	}
	keys := []string{"direction", "method", "tool", "uri", "arguments", "json"}
	if allowAny {
		keys = append(keys, "any")
	}
	if err := allowKeys(m, keys...); err != nil {
		return Match{}, err
	}
	var out Match
	if child, ok := m["direction"]; ok {
		s, err := scalar(child)
		if err != nil {
			return Match{}, err
		}
		switch s {
		case "c2s", "s2c", "any":
			out.Direction = s
		default:
			return Match{}, fmt.Errorf("line %d: direction must be c2s, s2c, or any", child.Line)
		}
	}
	if child, ok := m["method"]; ok {
		list, err := oneOrMany(child)
		if err != nil {
			return Match{}, err
		}
		out.Method = list
	}
	if child, ok := m["tool"]; ok {
		mt, err := parseMatcher(child)
		if err != nil {
			return Match{}, err
		}
		out.Tool = &mt
	}
	if child, ok := m["uri"]; ok {
		mt, err := parseMatcher(child)
		if err != nil {
			return Match{}, err
		}
		out.URI = &mt
	}
	if child, ok := m["arguments"]; ok {
		args, err := mapping(child)
		if err != nil {
			return Match{}, err
		}
		out.Arguments = map[string]Matcher{}
		names := make([]string, 0, len(args))
		for k := range args {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			mt, err := parseMatcher(args[k])
			if err != nil {
				return Match{}, fmt.Errorf("arguments.%s: %w", k, err)
			}
			out.Arguments[k] = mt
		}
	}
	if child, ok := m["json"]; ok {
		items, err := sequence(child)
		if err != nil {
			return Match{}, err
		}
		for _, item := range items {
			jm, err := mapping(item)
			if err != nil {
				return Match{}, err
			}
			if err := allowKeys(jm, "path", "matcher"); err != nil {
				return Match{}, err
			}
			cond := JSONCond{}
			if p, ok := jm["path"]; ok {
				s, err := scalar(p)
				if err != nil {
					return Match{}, err
				}
				if _, err := redact.ParsePath(s); err != nil {
					return Match{}, err
				}
				cond.Path = s
			} else {
				return Match{}, fmt.Errorf("line %d: json.path is required", item.Line)
			}
			if mt, ok := jm["matcher"]; ok {
				parsed, err := parseMatcher(mt)
				if err != nil {
					return Match{}, err
				}
				cond.Matcher = parsed
			} else {
				return Match{}, fmt.Errorf("line %d: json.matcher is required", item.Line)
			}
			out.JSON = append(out.JSON, cond)
		}
	}
	if child, ok := m["any"]; ok {
		if !allowAny {
			return Match{}, fmt.Errorf("line %d: nested any is not supported", child.Line)
		}
		items, err := sequence(child)
		if err != nil {
			return Match{}, err
		}
		if len(items) == 0 {
			return Match{}, fmt.Errorf("line %d: any must list at least one match", child.Line)
		}
		for _, item := range items {
			sub, err := parseMatch(item, false)
			if err != nil {
				return Match{}, err
			}
			if emptyMatch(sub) {
				return Match{}, fmt.Errorf("line %d: any entry is empty", item.Line)
			}
			out.Any = append(out.Any, sub)
		}
	}
	return out, nil
}

func emptyMatch(m Match) bool {
	return m.Direction == "" && len(m.Method) == 0 && m.Tool == nil && m.URI == nil && len(m.Arguments) == 0 && len(m.JSON) == 0 && len(m.Any) == 0
}

func parseMatcher(n *yaml.Node) (Matcher, error) {
	if n.Kind == yaml.ScalarNode {
		s := n.Value
		return Matcher{Eq: &s}, nil
	}
	m, err := mapping(n)
	if err != nil {
		return Matcher{}, err
	}
	if err := allowKeys(m, "eq", "glob", "regex", "in", "exists", "contains", "not"); err != nil {
		return Matcher{}, err
	}
	var out Matcher
	set := 0
	if child, ok := m["eq"]; ok {
		s, err := scalar(child)
		if err != nil {
			return Matcher{}, err
		}
		out.Eq = &s
		set++
	}
	if child, ok := m["glob"]; ok {
		s, err := scalar(child)
		if err != nil {
			return Matcher{}, err
		}
		if _, err := path.Match(s, "x"); err != nil {
			return Matcher{}, fmt.Errorf("line %d: bad glob: %w", child.Line, err)
		}
		out.Glob = &s
		set++
	}
	if child, ok := m["regex"]; ok {
		s, err := scalar(child)
		if err != nil {
			return Matcher{}, err
		}
		re, err := regexp.Compile(s)
		if err != nil {
			return Matcher{}, fmt.Errorf("line %d: bad regex: %w", child.Line, err)
		}
		out.Regex = re
		set++
	}
	if child, ok := m["in"]; ok {
		list, err := stringList(child)
		if err != nil {
			return Matcher{}, err
		}
		out.In = list
		set++
	}
	if child, ok := m["exists"]; ok {
		b, err := boolVal(child)
		if err != nil {
			return Matcher{}, err
		}
		out.Exists = &b
		set++
	}
	if child, ok := m["contains"]; ok {
		s, err := scalar(child)
		if err != nil {
			return Matcher{}, err
		}
		out.Contains = &s
		set++
	}
	if child, ok := m["not"]; ok {
		inner, err := parseMatcher(child)
		if err != nil {
			return Matcher{}, err
		}
		out.Not = &inner
		set++
	}
	if set != 1 {
		return Matcher{}, fmt.Errorf("line %d: matcher needs exactly one of eq, glob, regex, in, exists, contains, not", n.Line)
	}
	return out, nil
}

func (m Matcher) matchValue(v any, present bool) bool {
	if m.Not != nil {
		return !m.Not.matchValue(v, present)
	}
	if m.Exists != nil {
		exists := present && v != nil
		return exists == *m.Exists
	}
	if !present || v == nil {
		return false
	}
	s, ok := asString(v)
	if !ok {
		return false
	}
	switch {
	case m.Eq != nil:
		return s == *m.Eq
	case m.Glob != nil:
		ok, err := path.Match(*m.Glob, s)
		return err == nil && ok
	case m.Regex != nil:
		return m.Regex.MatchString(s)
	case m.In != nil:
		for _, item := range m.In {
			if s == item {
				return true
			}
		}
		return false
	case m.Contains != nil:
		return strings.Contains(s, *m.Contains)
	default:
		return false
	}
}

func asString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case json.Number:
		return t.String(), true
	case bool:
		if t {
			return "true", true
		}
		return "false", true
	default:
		return "", false
	}
}

func mapping(n *yaml.Node) (map[string]*yaml.Node, error) {
	if n.Kind == yaml.DocumentNode {
		if len(n.Content) != 1 {
			return nil, fmt.Errorf("line %d: empty document", n.Line)
		}
		n = n.Content[0]
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: expected a map", n.Line)
	}
	out := make(map[string]*yaml.Node, len(n.Content)/2)
	for i := 0; i < len(n.Content); i += 2 {
		k := n.Content[i]
		v := n.Content[i+1]
		if k.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("line %d: map key must be a string", k.Line)
		}
		if _, ok := out[k.Value]; ok {
			return nil, fmt.Errorf("line %d: duplicate key %q", k.Line, k.Value)
		}
		out[k.Value] = v
	}
	return out, nil
}

func sequence(n *yaml.Node) ([]*yaml.Node, error) {
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("line %d: expected a list", n.Line)
	}
	return n.Content, nil
}

func allowKeys(m map[string]*yaml.Node, keys ...string) error {
	ok := map[string]bool{}
	for _, k := range keys {
		ok[k] = true
	}
	var bad []string
	for k := range m {
		if !ok[k] {
			bad = append(bad, k)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	sort.Strings(bad)
	return fmt.Errorf("unknown fields: %s", strings.Join(bad, ", "))
}

func scalar(n *yaml.Node) (string, error) {
	if n.Kind != yaml.ScalarNode {
		return "", fmt.Errorf("line %d: expected a string", n.Line)
	}
	return n.Value, nil
}

func boolVal(n *yaml.Node) (bool, error) {
	s, err := scalar(n)
	if err != nil {
		return false, err
	}
	switch s {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("line %d: expected true or false", n.Line)
	}
}

func intVal(n *yaml.Node) (int, error) {
	s, err := scalar(n)
	if err != nil {
		return 0, err
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("line %d: expected an integer", n.Line)
	}
	return v, nil
}

func actionVal(n *yaml.Node) (Action, error) {
	s, err := scalar(n)
	if err != nil {
		return "", err
	}
	switch Action(s) {
	case ActionAllow, ActionDeny, ActionRedact, ActionApprove:
		return Action(s), nil
	default:
		return "", fmt.Errorf("line %d: unknown action %q; expected deny | approve | redact | allow", n.Line, s)
	}
}

func parsePhase(n *yaml.Node, ruleID string) (string, error) {
	s, err := scalar(n)
	if err != nil {
		return "", err
	}
	switch s {
	case "request", "response", "both":
		return s, nil
	default:
		return "", fmt.Errorf("line %d: rule %s: on/phase must be request, response, or both", n.Line, ruleID)
	}
}

func parseVelocity(n *yaml.Node, ruleID string) (*VelocitySpec, error) {
	m, err := mapping(n)
	if err != nil {
		return nil, err
	}
	if err := allowKeys(m, "limit", "window_seconds"); err != nil {
		return nil, fmt.Errorf("rule %s: %w", ruleID, err)
	}
	spec := &VelocitySpec{}
	if child, ok := m["limit"]; ok {
		v, err := intVal(child)
		if err != nil {
			return nil, err
		}
		spec.Limit = v
	}
	if child, ok := m["window_seconds"]; ok {
		v, err := intVal(child)
		if err != nil {
			return nil, err
		}
		spec.WindowSeconds = v
	}
	if spec.Limit < 1 || spec.WindowSeconds < 1 {
		return nil, fmt.Errorf("line %d: rule %s: velocity limit and window_seconds must be >= 1", n.Line, ruleID)
	}
	return spec, nil
}

func parseCredentials(n *yaml.Node) ([]Credential, error) {
	items, err := sequence(n)
	if err != nil {
		return nil, err
	}
	out := make([]Credential, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		m, err := mapping(item)
		if err != nil {
			return nil, err
		}
		if err := allowKeys(m, "id", "env", "file", "tools", "header"); err != nil {
			return nil, fmt.Errorf("line %d: %w", item.Line, err)
		}
		c := Credential{}
		if child, ok := m["id"]; ok {
			c.ID, err = scalar(child)
			if err != nil || strings.TrimSpace(c.ID) == "" {
				return nil, fmt.Errorf("line %d: credential id is required", item.Line)
			}
		} else {
			return nil, fmt.Errorf("line %d: credential id is required", item.Line)
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("line %d: duplicate credential id %q", item.Line, c.ID)
		}
		seen[c.ID] = true
		if child, ok := m["env"]; ok {
			c.Env, err = scalar(child)
			if err != nil || strings.TrimSpace(c.Env) == "" {
				return nil, fmt.Errorf("line %d: credential %s: env is required", item.Line, c.ID)
			}
		} else {
			return nil, fmt.Errorf("line %d: credential %s: env is required", item.Line, c.ID)
		}
		if child, ok := m["file"]; ok {
			c.File, err = scalar(child)
			if err != nil {
				return nil, err
			}
		}
		if child, ok := m["header"]; ok {
			c.Header, err = scalar(child)
			if err != nil {
				return nil, err
			}
		}
		if child, ok := m["tools"]; ok {
			c.Tools, err = stringList(child)
			if err != nil {
				return nil, fmt.Errorf("line %d: credential %s: %w", item.Line, c.ID, err)
			}
		}
		out = append(out, c)
	}
	return out, nil
}

func parseBlast(n *yaml.Node) (BlastConfig, error) {
	m, err := mapping(n)
	if err != nil {
		return BlastConfig{}, err
	}
	if err := allowKeys(m, "workspace", "sql_dsn"); err != nil {
		return BlastConfig{}, fmt.Errorf("line %d: %w", n.Line, err)
	}
	var cfg BlastConfig
	if child, ok := m["workspace"]; ok {
		cfg.Workspace, err = scalar(child)
		if err != nil {
			return BlastConfig{}, err
		}
	}
	if child, ok := m["sql_dsn"]; ok {
		cfg.SQLDSN, err = scalar(child)
		if err != nil {
			return BlastConfig{}, err
		}
	}
	return cfg, nil
}

func stringList(n *yaml.Node) ([]string, error) {
	items, err := sequence(n)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, err := scalar(item)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func oneOrMany(n *yaml.Node) ([]string, error) {
	if n.Kind == yaml.ScalarNode {
		return []string{n.Value}, nil
	}
	return stringList(n)
}
