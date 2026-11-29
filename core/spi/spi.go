// Package spi is the only surface Pro may import. Extensions may raise a
// decision's severity. A result that would loosen the gate is ignored.
package spi

import "github.com/nileshmishra/flightgate/core/policy"

// Context is the slice of a message an extension is allowed to see.
type Context struct {
	Phase     string
	Direction string
	Method    string
	Tool      string
	URI       string
}

// Extension is implemented by optional Pro modules.
type Extension interface {
	ID() string
	Tighten(ctx Context, d policy.Decision) (policy.Decision, error)
}

// Apply runs extensions in order. Redact operations already chosen by core
// are preserved. An extension cannot lower severity.
func Apply(exts []Extension, ctx Context, d policy.Decision) policy.Decision {
	cur := d
	for _, ext := range exts {
		if ext == nil {
			continue
		}
		next, err := ext.Tighten(ctx, cur)
		if err != nil || next.Action == "" {
			continue
		}
		if policy.Severity(next.Action) < policy.Severity(cur.Action) {
			continue
		}
		if next.Action == cur.Action && next.RuleID == "" && next.Reason == "" {
			continue
		}
		ops := cur.RedactOps
		classes := cur.SecretClasses
		matches := cur.Matches
		approve := cur.Approve
		cur.Action = next.Action
		if next.RuleID != "" {
			cur.RuleID = next.RuleID
		}
		if next.Reason != "" {
			cur.Reason = next.Reason
		}
		cur.RedactOps = ops
		cur.SecretClasses = classes
		cur.Matches = matches
		cur.Approve = approve
		if cur.Action != policy.ActionApprove {
			cur.Approve = nil
		}
	}
	return cur
}
