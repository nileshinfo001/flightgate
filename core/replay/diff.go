package replay

import (
	"encoding/json"
	"os"
	"strings"

	"github.com/nileshmishra/flightgate/core/policy"
	"github.com/nileshmishra/flightgate/core/protocol"
	"github.com/nileshmishra/flightgate/core/trace"
)

// Change is one recorded call whose decision differs from a policy.
type Change struct {
	ID   string
	Tool string
	Old  string
	New  string
}

// DiffOptions selects the policy used for a dry-run comparison.
// A missing policy file keeps the recorded rule_evaluation snapshot.
type DiffOptions struct {
	Policy       *policy.Policy
	PolicyPath   string
	RecordedHash string
}

// DiffResult is the comparison. Decisions is one entry per request, in order.
type DiffResult struct {
	Changes   []Change
	Decisions []string
	Warning   string
}

// Diff compares recorded requests with a policy. It does not call upstream.
func Diff(events []trace.Event, audits []trace.AuditRecord, opt DiffOptions) (DiffResult, error) {
	res := DiffResult{Changes: []Change{}, Decisions: []string{}}
	pol := opt.Policy
	if opt.PolicyPath != "" {
		body, err := os.ReadFile(opt.PolicyPath)
		if err != nil {
			res.Warning = "policy hash mismatch: policy file is missing; using the recorded rule_evaluation snapshot"
			pol = nil
		} else {
			if opt.RecordedHash != "" && policy.Hash(body) != opt.RecordedHash {
				res.Warning = "policy hash mismatch: policy file has changed since this call was recorded"
			}
			if pol == nil {
				loaded, err := policy.Load(body)
				if err != nil {
					return res, err
				}
				pol = loaded
			}
		}
	}
	byExchange := map[string]trace.AuditRecord{}
	for _, row := range audits {
		if row.ExchangeID != "" {
			byExchange[row.ExchangeID] = row
		}
	}
	for _, ev := range events {
		if ev.Direction != "c2s" || ev.Kind != string(protocol.KindRequest) {
			continue
		}
		old := strings.ToUpper(ev.Decision)
		id := ev.JSONRPCID
		if id == "" {
			id = ev.ExchangeID
		}
		var next string
		if pol == nil {
			next = snapshotDecision(byExchange[ev.ExchangeID], old)
		} else {
			msg, err := protocol.Parse(ev.Payload)
			if err != nil {
				return res, err
			}
			tool, args := msg.Tool()
			if tool == "" {
				tool = ev.ToolName
			}
			d := pol.Evaluate(policy.Input{
				Phase: "request", Direction: "c2s", Method: msg.Method, Tool: tool,
				URI: msg.URI(), Arguments: args, Document: msg.Document(tool, msg.URI(), args),
			})
			next = strings.ToUpper(string(d.Action))
		}
		res.Decisions = append(res.Decisions, id+"="+next)
		if old != "" && !strings.EqualFold(old, next) {
			tool := ev.ToolName
			res.Changes = append(res.Changes, Change{ID: id, Tool: tool, Old: old, New: next})
		}
	}
	return res, nil
}

func snapshotDecision(row trace.AuditRecord, fallback string) string {
	if strings.TrimSpace(row.RuleEvaluation) != "" {
		var snap struct {
			Rules []policy.RuleEval `json:"rules"`
		}
		if json.Unmarshal([]byte(row.RuleEvaluation), &snap) == nil {
			best := -1
			dec := ""
			for _, rule := range snap.Rules {
				if !rule.Matched || rule.ShortCircuited || rule.Decision == "" {
					continue
				}
				rank := policy.Severity(policy.Action(strings.ToLower(rule.Decision)))
				if rank >= best {
					best = rank
					dec = strings.ToUpper(rule.Decision)
				}
			}
			if dec != "" {
				return dec
			}
		}
	}
	if row.Decision != "" {
		return strings.ToUpper(row.Decision)
	}
	return strings.ToUpper(fallback)
}
