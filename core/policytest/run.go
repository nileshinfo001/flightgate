// Package policytest dry-runs a policy over recorded or ad-hoc tool calls.
package policytest

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nileshmishra/flightgate/core/policy"
)

// Call is one tools/call the dry run evaluates.
type Call struct {
	ID        string         `json:"id"`
	Tool      string         `json:"tool"`
	Args      map[string]any `json:"args"`
	Direction string         `json:"direction"`
	Method    string         `json:"method"`
	Expect    string         `json:"expect,omitempty"`
}

// Options is one in-memory run. Nothing is executed upstream.
type Options struct {
	Policy        *policy.Policy
	Old           *policy.Policy
	Calls         []Call
	FailOnDeny    bool
	FailOnApprove bool
	Verbose       bool
	JSON          bool
	Out           io.Writer
}

// Row is one evaluated call.
type Row struct {
	ID          string `json:"id"`
	Tool        string `json:"tool"`
	Args        string `json:"args"`
	OldDecision string `json:"old_decision,omitempty"`
	NewDecision string `json:"new_decision"`
	Change      string `json:"change"`
	RuleID      string `json:"rule_id,omitempty"`
}

// Case is one machine-readable policy test result.
type Case struct {
	CaseID   string `json:"case_id"`
	ToolName string `json:"tool_name"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Passed   bool   `json:"passed"`
	RuleID   string `json:"rule_id"`
}

// Summary is the table plus exit status.
type Summary struct {
	Total   int    `json:"total"`
	Allow   int    `json:"allow"`
	Deny    int    `json:"deny"`
	Approve int    `json:"approve"`
	Redact  int    `json:"redact"`
	Changed int    `json:"changed"`
	Passed  int    `json:"passed"`
	Failed  int    `json:"failed"`
	Rows    []Row  `json:"rows"`
	Cases   []Case `json:"cases"`
	Exit    int    `json:"-"`
}

// Run evaluates calls. Exit is 0 or 1. Invalid policy is the caller's exit 2.
func Run(opt Options) (Summary, error) {
	if opt.Policy == nil {
		return Summary{Exit: 2}, fmt.Errorf("policy is required")
	}
	if opt.Out == nil {
		opt.Out = io.Discard
	}
	var fresh policy.VelocityTracker
	var oldTrack policy.VelocityTracker
	sum := Summary{}
	for i, call := range opt.Calls {
		if call.ID == "" {
			call.ID = fmt.Sprintf("%d", i+1)
		}
		if call.Method == "" {
			call.Method = "tools/call"
		}
		if call.Direction == "" {
			call.Direction = "request"
		}
		next := decide(opt.Policy, &fresh, call)
		row := Row{
			ID:          call.ID,
			Tool:        call.Tool,
			Args:        brief(call.Args),
			NewDecision: strings.ToUpper(string(next.Action)),
			Change:      "same",
			RuleID:      next.RuleID,
		}
		if opt.Old != nil {
			prev := decide(opt.Old, &oldTrack, call)
			row.OldDecision = strings.ToUpper(string(prev.Action))
			if row.OldDecision != row.NewDecision {
				row.Change = row.OldDecision + " -> " + row.NewDecision
				sum.Changed++
			}
		}
		expected := row.NewDecision
		if call.Expect != "" {
			expected = strings.ToUpper(call.Expect)
		} else if row.OldDecision != "" {
			expected = row.OldDecision
		}
		passed := expected == row.NewDecision
		if opt.FailOnDeny && row.NewDecision == "DENY" {
			passed = false
		}
		if opt.FailOnApprove && row.NewDecision == "APPROVE" {
			passed = false
		}
		if passed {
			sum.Passed++
		} else {
			sum.Failed++
		}
		sum.Cases = append(sum.Cases, Case{
			CaseID:   call.ID,
			ToolName: call.Tool,
			Expected: expected,
			Actual:   row.NewDecision,
			Passed:   passed,
			RuleID:   next.RuleID,
		})
		switch strings.ToLower(row.NewDecision) {
		case "allow":
			sum.Allow++
		case "deny":
			sum.Deny++
		case "approve":
			sum.Approve++
		case "redact":
			sum.Redact++
		}
		sum.Rows = append(sum.Rows, row)
		sum.Total++
	}
	sum.Exit = 0
	if sum.Changed > 0 || (opt.FailOnDeny && sum.Deny > 0) || (opt.FailOnApprove && sum.Approve > 0) {
		sum.Exit = 1
	}
	if err := render(opt, sum); err != nil {
		return sum, err
	}
	return sum, nil
}

func decide(p *policy.Policy, tr *policy.VelocityTracker, call Call) policy.Decision {
	doc := map[string]any{
		"method":    call.Method,
		"tool":      call.Tool,
		"arguments": call.Args,
		"params":    map[string]any{"name": call.Tool, "arguments": call.Args},
	}
	in := policy.Input{
		Phase:     call.Direction,
		Method:    call.Method,
		Tool:      call.Tool,
		Arguments: call.Args,
		Document:  doc,
	}
	in.Observed = tr.Observe(p, in, time.Now())
	return p.Evaluate(in)
}

// ParseCalls accepts a JSON array or an object with a calls array.
func ParseCalls(b []byte) ([]Call, error) {
	b = bytesTrim(b)
	if len(b) == 0 {
		return nil, fmt.Errorf("trace is empty")
	}
	if b[0] == '[' {
		var calls []Call
		if err := json.Unmarshal(b, &calls); err != nil {
			return nil, err
		}
		return calls, nil
	}
	var box struct {
		Calls []Call `json:"calls"`
	}
	if err := json.Unmarshal(b, &box); err != nil {
		return nil, err
	}
	if box.Calls == nil {
		return nil, fmt.Errorf("trace JSON needs a calls array")
	}
	return box.Calls, nil
}

func render(opt Options, sum Summary) error {
	if opt.JSON {
		b, err := json.MarshalIndent(sum, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(opt.Out, "%s\n", b)
		return err
	}
	old := opt.Old != nil
	headers := []string{"ID", "Tool", "Path/Args", "New Decision", "Change"}
	if old {
		headers = []string{"ID", "Tool", "Path/Args", "Old Decision", "New Decision", "Change"}
	}
	rows := [][]string{headers}
	for _, row := range sum.Rows {
		if old {
			rows = append(rows, []string{row.ID, row.Tool, row.Args, row.OldDecision, row.NewDecision, row.Change})
		} else {
			rows = append(rows, []string{row.ID, row.Tool, row.Args, row.NewDecision, row.Change})
		}
		if opt.Verbose {
			// extra line is kept inside the args column already
		}
	}
	width := make([]int, len(headers))
	for _, row := range rows {
		for i, cell := range row {
			if len(cell) > width[i] {
				width[i] = len(cell)
			}
		}
	}
	for _, row := range rows {
		for i, cell := range row {
			if i > 0 {
				fmt.Fprint(opt.Out, "  ")
			}
			fmt.Fprintf(opt.Out, "%-*s", width[i], cell)
		}
		fmt.Fprintln(opt.Out)
	}
	fmt.Fprintf(opt.Out, "Total %d  ALLOW %d  DENY %d  APPROVE %d  REDACT %d  Changed %d\n",
		sum.Total, sum.Allow, sum.Deny, sum.Approve, sum.Redact, sum.Changed)
	return nil
}

func brief(args map[string]any) string {
	if len(args) == 0 {
		return "-"
	}
	if p, ok := args["path"].(string); ok && len(args) == 1 {
		return p
	}
	if c, ok := args["command"].(string); ok && len(args) == 1 {
		return c
	}
	b, err := json.Marshal(args)
	if err != nil {
		return "-"
	}
	s := string(b)
	if len(s) > 48 {
		return s[:45] + "..."
	}
	return s
}

func bytesTrim(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}
