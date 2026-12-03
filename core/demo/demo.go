// Package demo replays an embedded incident with no live tool calls.
package demo

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nileshmishra/flightgate/core/policy"
	"github.com/nileshmishra/flightgate/core/protocol"
	"github.com/nileshmishra/flightgate/core/redact"
	"github.com/nileshmishra/flightgate/core/trace"
)

//go:embed demo-policy.yaml
var policyYAML []byte

//go:embed demo-incident.json
var incidentJSON []byte

// SessionID is the stable sqlite session for the embedded story.
const SessionID = "demo-incident"

// Options controls playback speed and output.
type Options struct {
	Store   *trace.Store
	Speed   float64
	JSON    bool
	NoColor bool
	Out     io.Writer
	Version string
}

type incident struct {
	Title string `json:"title"`
	Steps []step `json:"steps"`
}

type step struct {
	Name      string         `json:"name"`
	Tool      string         `json:"tool"`
	Args      map[string]any `json:"args"`
	Direction string         `json:"direction"`
	Result    map[string]any `json:"result"`
	Repeat    int            `json:"repeat"`
	Expect    string         `json:"expect"`
	PauseMS   int            `json:"pause_ms"`
}

type printed struct {
	Step     int    `json:"step"`
	Tool     string `json:"tool"`
	Decision string `json:"decision"`
	RuleID   string `json:"rule_id"`
}

// Run evaluates the embedded story, writes it to the database, and prints the transcript.
func Run(ctx context.Context, opt Options) error {
	if opt.Store == nil {
		return fmt.Errorf("database is required")
	}
	if opt.Out == nil {
		opt.Out = io.Discard
	}
	pol, err := policy.Load(policyYAML)
	if err != nil {
		return err
	}
	var story incident
	if err := json.Unmarshal(incidentJSON, &story); err != nil {
		return err
	}
	hash := policy.Hash(policyYAML)
	if err := opt.Store.ReplaceSession(SessionID, trace.SessionStart{
		Transport:  "replay",
		PolicyHash: hash,
		PolicyPath: "testdata/demo-policy.yaml",
		Version:    opt.Version,
	}); err != nil {
		return err
	}
	var tracker policy.VelocityTracker
	var lines []printed
	n := 0
	for _, st := range story.Steps {
		repeat := st.Repeat
		if repeat < 1 {
			repeat = 1
		}
		var last policy.Decision
		for i := 0; i < repeat; i++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			args := st.Args
			if repeat > 1 {
				args = map[string]any{}
				for k, v := range st.Args {
					args[k] = v
				}
				if p, ok := args["path"].(string); ok {
					args["path"] = fmt.Sprintf("%s-%d", p, i+1)
				}
			}
			d, err := play(opt.Store, pol, hash, &tracker, st, args, n+1)
			if err != nil {
				return err
			}
			last = d
			n++
			if err := sleep(ctx, st.PauseMS, opt.Speed); err != nil {
				return err
			}
		}
		got := string(last.Action)
		if st.Expect != "" && got != st.Expect {
			return fmt.Errorf("step %s: got %s, want %s", st.Name, got, st.Expect)
		}
		lines = append(lines, printed{Step: len(lines) + 1, Tool: st.Tool, Decision: strings.ToUpper(got), RuleID: last.RuleID})
	}
	return writeReport(opt, story.Title, lines)
}

func play(st *trace.Store, pol *policy.Policy, hash string, tracker *policy.VelocityTracker, stStep step, args map[string]any, rpc int) (policy.Decision, error) {
	phase := stStep.Direction
	if phase == "" {
		phase = "request"
	}
	msg := map[string]any{
		"jsonrpc": "2.0",
		"id":      rpc,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      stStep.Tool,
			"arguments": args,
		},
	}
	if phase == "response" {
		delete(msg, "method")
		delete(msg, "params")
		msg["result"] = stStep.Result
	}
	doc := map[string]any{
		"method":    "tools/call",
		"tool":      stStep.Tool,
		"arguments": args,
		"params":    map[string]any{"name": stStep.Tool, "arguments": args},
	}
	if stStep.Result != nil {
		doc["result"] = stStep.Result
	}
	in := policy.Input{
		Phase:     phase,
		Direction: "c2s",
		Method:    "tools/call",
		Tool:      stStep.Tool,
		Arguments: args,
		Document:  doc,
	}
	if phase == "response" {
		in.Direction = "s2c"
	}
	in.Observed = tracker.Observe(pol, in, time.Now())
	d := pol.Evaluate(in)
	original, err := protocol.Marshal(msg)
	if err != nil {
		return d, err
	}
	bodyAny, err := protocol.Clone(msg)
	if err != nil {
		return d, err
	}
	body := bodyAny.(map[string]any)
	hits := 0
	if d.Action != policy.ActionDeny {
		hits += len(redact.ApplyPaths(body, d.RedactOps))
	}
	hits += len(redact.Scan(body, d.SecretClasses))
	redacted, err := protocol.Marshal(body)
	if err != nil {
		return d, err
	}
	var sent []byte
	switch d.Action {
	case policy.ActionDeny:
		sent = nil
	default:
		sent = redacted
	}
	parsed, err := protocol.Parse(original)
	if err != nil {
		return d, err
	}
	fp := ""
	if parsed.Kind() == protocol.KindRequest {
		fp, _ = parsed.Fingerprint()
	}
	kind := string(parsed.Kind())
	eval, _ := json.Marshal(map[string]any{
		"rules":      d.Evaluations,
		"velocity":   d.Velocity,
		"redactions": d.RedactMatches,
	})
	_, err = st.Append(SessionID, trace.NewEvent{
		Direction:      in.Direction,
		Kind:           kind,
		JSONRPCID:      parsed.IDKey(),
		JSONRPCIDType:  parsed.IDType,
		Method:         "tools/call",
		ToolName:       stStep.Tool,
		ExchangeID:     trace.NewID(),
		Payload:        redacted,
		Fingerprint:    fp,
		RedactionCount: hits,
		Decision:       string(d.Action),
		DecisionRuleID: d.RuleID,
		DecisionReason: d.Reason,
		Audit: &trace.AuditRecord{
			ToolName:         stStep.Tool,
			RuleEvaluation:   string(eval),
			PolicyHash:       hash,
			PolicyFile:       "testdata/demo-policy.yaml",
			Direction:        phase,
			OriginalPayload:  string(original),
			RedactedPayload:  string(redacted),
			SentPayload:      string(sent),
			IsReplay:         true,
			Decision:         string(d.Action),
			RuleID:           d.RuleID,
			RuleName:         d.RuleName,
			MatchedCondition: d.MatchedCondition,
			Reason:           d.Reason,
		},
	})
	return d, err
}

func writeReport(opt Options, title string, lines []printed) error {
	if opt.JSON {
		b, err := json.MarshalIndent(map[string]any{
			"banner":  "REPLAY - No live side effects",
			"title":   title,
			"session": SessionID,
			"steps":   lines,
			"next": []string{
				"Run: flightgate explain --last-denied to see why delete_file was denied",
				"flightgate trace --session demo-incident",
			},
		}, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(opt.Out, "%s\n", b)
		return err
	}
	banner := "REPLAY - No live side effects"
	if !opt.NoColor {
		banner = "\x1b[33m" + banner + "\x1b[0m"
	}
	fmt.Fprintln(opt.Out, banner)
	fmt.Fprintln(opt.Out, title)
	fmt.Fprintln(opt.Out)
	for _, line := range lines {
		fmt.Fprintf(opt.Out, "%d. %s\n   %s", line.Step, line.Tool, line.Decision)
		if line.RuleID != "" {
			fmt.Fprintf(opt.Out, "  #%s", line.RuleID)
		}
		fmt.Fprintln(opt.Out)
	}
	fmt.Fprintln(opt.Out, "Next:")
	fmt.Fprintln(opt.Out, "  Run: flightgate explain --last-denied to see why delete_file was denied")
	fmt.Fprintln(opt.Out, "  flightgate trace --session demo-incident")
	return nil
}

func sleep(ctx context.Context, ms int, speed float64) error {
	if speed == 0 || ms <= 0 {
		return nil
	}
	d := time.Duration(float64(ms)/speed) * time.Millisecond
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
