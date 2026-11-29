package policy

import (
	"encoding/json"

	"github.com/nileshmishra/flightgate/core/redact"
)

// Input is one message presented to the evaluator.
type Input struct {
	Phase     string
	Direction string
	Method    string
	Tool      string
	URI       string
	Arguments map[string]any
	Document  map[string]any
}

// MatchRecord is one rule that matched, or the default when nothing did.
type MatchRecord struct {
	RuleID         string
	Source         string
	Action         Action
	Severity       int
	Winner         bool
	AppliesToWire  bool
	Reason         string
	MatchedPath    string
	RedactionsJSON string
}

// Decision is the gate plus the edits to apply when the message is stored
// or forwarded. Deny stores a secret-scanned copy and does not forward.
type Decision struct {
	Action        Action
	RuleID        string
	Reason        string
	Matches       []MatchRecord
	RedactOps     []redact.Op
	SecretClasses []string
	Approve       *ApproveSpec
}

// Scrub reports whether secret scan or path replacement should edit the body
// that is written to the database.
func (d Decision) Scrub() bool {
	return d.Action != ActionDeny && (len(d.RedactOps) > 0 || len(d.SecretClasses) > 0) || len(d.SecretClasses) > 0
}

// ForwardNow reports whether the peer should receive the message immediately.
func (d Decision) ForwardNow() bool {
	return d.Action == ActionAllow || d.Action == ActionRedact
}

// Evaluate collects every matching rule and keeps the most severe gate.
func (p *Policy) Evaluate(in Input) Decision {
	var matched []ruled
	for _, rule := range p.Rules {
		if rule.Phase != "both" && rule.Phase != in.Phase {
			continue
		}
		ok, where := rule.Match.matches(in)
		if !ok {
			continue
		}
		matched = append(matched, ruled{rule: rule, path: where})
	}

	d := Decision{}
	if p.Defaults.SecretScan.Enabled {
		d.SecretClasses = append([]string(nil), p.Defaults.SecretScan.Classes...)
	}

	if len(matched) == 0 {
		d.Action = p.defaultFor(in.Method)
		if gated(in.Method) {
			d.Matches = []MatchRecord{{
				Source:   "default",
				Action:   d.Action,
				Severity: Severity(d.Action),
				Winner:   true,
				Reason:   "no rule matched",
			}}
		}
		d.RuleID = ""
		d.Reason = "no rule matched"
		return d
	}

	best := 0
	var gate []ruled
	for _, mr := range matched {
		s := Severity(mr.rule.Action)
		if s > best {
			best = s
			gate = []ruled{mr}
			continue
		}
		if s == best {
			gate = append(gate, mr)
		}
	}
	d.Action = gate[0].rule.Action
	d.RuleID = gate[0].rule.ID
	reasons := make([]string, 0, len(gate))
	for _, mr := range gate {
		reasons = append(reasons, mr.rule.Reason)
	}
	d.Reason = joinReasons(reasons)

	if d.Action == ActionApprove {
		d.Approve = mergeApprove(gate)
	}
	if d.Action != ActionDeny {
		for _, mr := range matched {
			for _, spec := range mr.rule.Redact {
				d.RedactOps = append(d.RedactOps, redact.Op{
					Path:        spec.Path,
					Class:       spec.Class,
					Replacement: spec.Replacement,
					RuleID:      mr.rule.ID,
				})
			}
		}
	}

	winners := map[string]bool{}
	for _, mr := range gate {
		winners[mr.rule.ID] = true
	}
	for _, mr := range matched {
		rec := MatchRecord{
			RuleID:        mr.rule.ID,
			Source:        "user",
			Action:        mr.rule.Action,
			Severity:      Severity(mr.rule.Action),
			Winner:        winners[mr.rule.ID] && mr.rule.Action == d.Action,
			AppliesToWire: mr.rule.Action == ActionRedact && d.Action != ActionDeny && len(mr.rule.Redact) > 0,
			Reason:        mr.rule.Reason,
			MatchedPath:   mr.path,
		}
		if len(mr.rule.Redact) > 0 {
			b, err := json.Marshal(mr.rule.Redact)
			if err == nil {
				rec.RedactionsJSON = string(b)
			}
		}
		d.Matches = append(d.Matches, rec)
	}
	return d
}

func (p *Policy) defaultFor(method string) Action {
	key := "other"
	switch method {
	case "tools/call":
		key = "tools_call"
	case "resources/read":
		key = "resources_read"
	case "prompts/get":
		key = "prompts_get"
	case "sampling/createMessage":
		key = "sampling"
	}
	if a, ok := p.Defaults.OnMatchMiss[key]; ok && a != "" {
		return a
	}
	return ActionAllow
}

func gated(method string) bool {
	switch method {
	case "tools/call", "resources/read", "prompts/get", "sampling/createMessage":
		return true
	default:
		return false
	}
}

type ruled struct {
	rule Rule
	path string
}

func (m Match) matches(in Input) (bool, string) {
	if m.Direction != "" && m.Direction != "any" && m.Direction != in.Direction {
		return false, ""
	}
	if len(m.Method) > 0 && !containsStr(m.Method, in.Method) {
		return false, ""
	}
	where := ""
	if len(m.Method) > 0 {
		where = "method"
	}
	if m.Tool != nil {
		if !m.Tool.matchValue(in.Tool, in.Tool != "") {
			return false, ""
		}
		where = "tool"
	}
	if m.URI != nil {
		if !m.URI.matchValue(in.URI, in.URI != "") {
			return false, ""
		}
		where = "uri"
	}
	if len(m.Arguments) > 0 {
		for k, matcher := range m.Arguments {
			val, ok := lookupArg(in.Arguments, k)
			if !matcher.matchValue(val, ok) {
				return false, ""
			}
			where = "arguments." + k
		}
	}
	if len(m.JSON) > 0 {
		for _, cond := range m.JSON {
			val, ok := redact.Lookup(in.Document, cond.Path)
			if !cond.Matcher.matchValue(val, ok) {
				return false, ""
			}
			where = cond.Path
		}
	}
	if len(m.Any) > 0 {
		found := false
		anyWhere := ""
		for _, sub := range m.Any {
			ok, w := sub.matches(in)
			if ok {
				found = true
				anyWhere = w
				break
			}
		}
		if !found {
			return false, ""
		}
		if anyWhere != "" {
			where = anyWhere
		}
	}
	if where == "" {
		where = "match"
	}
	return true, where
}

func lookupArg(args map[string]any, key string) (any, bool) {
	if args == nil {
		return nil, false
	}
	v, ok := args[key]
	return v, ok
}

func containsStr(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

func joinReasons(reasons []string) string {
	out := ""
	for i, r := range reasons {
		if i == 0 {
			out = r
			continue
		}
		out += "; " + r
	}
	return out
}

func mergeApprove(gate []ruled) *ApproveSpec {
	var spec *ApproveSpec
	for _, mr := range gate {
		if mr.rule.Approve == nil {
			continue
		}
		cur := *mr.rule.Approve
		if spec == nil {
			copied := cur
			spec = &copied
			continue
		}
		if cur.TimeoutMs > 0 && cur.TimeoutMs < spec.TimeoutMs {
			spec.TimeoutMs = cur.TimeoutMs
		}
		if cur.OnTimeout == ActionDeny {
			spec.OnTimeout = ActionDeny
		}
	}
	if spec == nil {
		return &ApproveSpec{TimeoutMs: 120000, OnTimeout: ActionDeny}
	}
	return spec
}
