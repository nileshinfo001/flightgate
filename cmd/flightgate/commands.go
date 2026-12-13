package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nileshmishra/flightgate/core/demo"
	"github.com/nileshmishra/flightgate/core/explain"
	"github.com/nileshmishra/flightgate/core/policy"
	"github.com/nileshmishra/flightgate/core/policytest"
	"github.com/nileshmishra/flightgate/core/protocol"
	"github.com/nileshmishra/flightgate/core/trace"
	"github.com/nileshmishra/flightgate/core/wrap"
	"github.com/nileshmishra/flightgate/internal/scanner"
)

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", defaultDB(), "sqlite database path")
	last := fs.Bool("last", false, "most recent tool call")
	lastDenied := fs.Bool("last-denied", false, "most recent deny")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 1 || (fs.NArg() == 0 && !*last && !*lastDenied) {
		fmt.Fprintln(stderr, "usage: flightgate explain (--last | --last-denied | ID)")
		return 2
	}
	store, err := trace.Open(*dbPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer store.Close()
	res, err := explain.Run(explain.Options{
		Store: store, ID: fs.Arg(0), Last: *last, LastDenied: *lastDenied, JSON: *asJSON,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if res.Warning != "" {
		fmt.Fprintln(stderr, res.Warning)
	}
	fmt.Fprint(stdout, res.Text)
	return res.Code
}

func cmdDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo-incident", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", defaultDB(), "sqlite database path")
	speedFlag := fs.String("speed", "1x", "playback speed, such as 1x, 2x, or 0")
	asJSON := fs.Bool("json", false, "machine-readable transcript")
	noColor := fs.Bool("no-color", false, "plain text")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	speed, err := parseSpeed(*speedFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	store, err := trace.Open(*dbPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer store.Close()
	err = demo.Run(context.Background(), demo.Options{
		Store: store, Speed: speed, JSON: *asJSON, NoColor: *noColor, Out: stdout, Version: version,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func cmdPolicyTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "", "policy file")
	oldPath := fs.String("old-policy", "", "previous policy file")
	tracePath := fs.String("trace", "", "trace JSON file")
	toolName := fs.String("tool", "", "ad-hoc tool name")
	argsJSON := fs.String("args", "", "ad-hoc arguments JSON")
	last := fs.Int("last", 0, "re-evaluate the last N stored calls")
	dbPath := fs.String("db", defaultDB(), "sqlite database path")
	failDeny := fs.Bool("fail-on-deny", false, "exit 1 when any call is deny")
	failApprove := fs.Bool("fail-on-approve", false, "exit 1 when any call is approve")
	verbose := fs.Bool("verbose", false, "include argument detail")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	path, err := findPolicy(*policyPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	pol, _, err := policy.LoadFile(path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	var old *policy.Policy
	if *oldPath != "" {
		old, _, err = policy.LoadFile(*oldPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	var calls []policytest.Call
	switch {
	case *toolName != "":
		var parsed map[string]any
		if *argsJSON != "" {
			if err := json.Unmarshal([]byte(*argsJSON), &parsed); err != nil {
				fmt.Fprintln(stderr, err)
				return 2
			}
		}
		calls = []policytest.Call{{ID: "ad-hoc", Tool: *toolName, Args: parsed}}
	case *tracePath != "":
		b, err := os.ReadFile(*tracePath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		calls, err = policytest.ParseCalls(b)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	case *last > 0:
		store, err := trace.Open(*dbPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		rows, err := store.LastAudits(*last)
		store.Close()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		for _, row := range rows {
			calls = append(calls, auditCall(row))
		}
	default:
		fmt.Fprintln(stderr, "usage: flightgate policy test --tool NAME --args JSON | --trace FILE | --last N")
		return 2
	}
	sum, err := policytest.Run(policytest.Options{
		Policy: pol, Old: old, Calls: calls,
		FailOnDeny: *failDeny, FailOnApprove: *failApprove,
		Verbose: *verbose, JSON: *asJSON, Out: stdout,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return sum.Exit
}

func cmdWrap(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	config := fs.String("config", "", "MCP client config")
	policyPath := fs.String("policy", "", "policy file")
	all := fs.Bool("all", false, "wrap every server")
	skip := fs.Bool("skip-check", false, "skip the static pre-wrap check")
	force := fs.Bool("force", false, "rewrite the config even when high-severity findings exist")
	scannerBin := fs.String("scanner", "", "external scanner command for local server paths")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	path := *config
	if path == "" {
		found, err := wrap.Detect()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		path = found
	}
	pol, err := findPolicy(*policyPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if !*skip {
		if code := preWrap(path, *all, *force, *scannerBin, fs.Args(), stderr); code != 0 {
			return code
		}
	}
	if err := wrap.Wrap(path, pol, *all, fs.Args()); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "wrapped %s\n", path)
	return 0
}

func preWrap(path string, all, force bool, scannerBin string, names []string, stderr io.Writer) int {
	servers, err := wrap.Selected(path, all, names)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	base := filepath.Dir(path)
	var dirs []string
	seen := map[string]bool{}
	var findings []scanner.Finding
	for _, srv := range servers {
		got, dir := scanner.Inspect(base, srv.Command, srv.Args)
		findings = append(findings, got...)
		if dir != "" && !seen[dir] {
			seen[dir] = true
			dirs = append(dirs, dir)
		}
	}
	for _, f := range findings {
		fmt.Fprintf(stderr, "check: %s %s: %s\n", f.Severity, f.File, f.Message)
	}
	if err := scanner.RunExternal(context.Background(), scannerBin, dirs, stderr); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !scanner.HasHigh(findings) || force {
		return 0
	}
	if !stdinTerminal() || !scanner.Confirm(os.Stdin, stderr) {
		fmt.Fprintln(stderr, "wrap cancelled: high-severity findings; pass --force to rewrite the config")
		return 1
	}
	return 0
}

func stdinTerminal() bool {
	st, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

func cmdUnwrap(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("unwrap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	config := fs.String("config", "", "MCP client config")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	path := *config
	if path == "" {
		found, err := wrap.Detect()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		path = found
	}
	if err := wrap.Unwrap(path); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "restored %s\n", path)
	return 0
}

func cmdTraceFilter(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", defaultDB(), "sqlite database path")
	session := fs.String("session", "", "session id")
	toolName := fs.String("tool", "", "tool name")
	decision := fs.String("decision", "", "ALLOW, DENY, APPROVE, or REDACT")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	store, err := trace.Open(*dbPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer store.Close()
	if *session == "" && *toolName == "" && *decision == "" {
		sessions, err := store.Sessions(50)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		for _, s := range sessions {
			fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\t%s\n", s.ID, s.StartedAt, s.Transport, s.ClientName, s.ServerName)
		}
		return 0
	}
	events, err := store.SearchEvents(trace.EventFilter{
		SessionID: *session, Tool: *toolName, Decision: *decision, Limit: 200,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	for _, ev := range events {
		fmt.Fprintf(stdout, "%s\t%d\t%s\t%s\t%s\t%s\t%s\n",
			ev.SessionID, ev.Seq, ev.Direction, ev.Kind, ev.ToolName, ev.Decision, ev.DecisionRuleID)
	}
	return 0
}

func printReplayDiff(stdout io.Writer, events []trace.Event, policyPath string) error {
	pol, _, err := policy.LoadFile(policyPath)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "policy diff")
	for _, ev := range events {
		if ev.Kind != "request" || ev.Direction != "c2s" {
			continue
		}
		msg, err := protocol.Parse(ev.Payload)
		if err != nil {
			continue
		}
		tool, args := msg.Tool()
		if tool == "" {
			tool = ev.ToolName
		}
		d := pol.Evaluate(policy.Input{
			Phase: "request", Direction: "c2s", Method: msg.Method, Tool: tool, Arguments: args,
			Document: msg.Document(tool, msg.URI(), args),
		})
		recorded := strings.ToUpper(ev.Decision)
		if recorded == "" {
			recorded = "-"
		}
		next := strings.ToUpper(string(d.Action))
		change := "same"
		if !strings.EqualFold(recorded, next) {
			change = recorded + " -> " + next
		}
		fmt.Fprintf(stdout, "%d\t%s\trecorded %s\tpolicy %s\t%s\n", ev.Seq, tool, recorded, next, change)
	}
	return nil
}

func auditCall(row trace.AuditRecord) policytest.Call {
	args := map[string]any{}
	var msg map[string]any
	if json.Unmarshal([]byte(row.OriginalPayload), &msg) == nil {
		if params, ok := msg["params"].(map[string]any); ok {
			if box, ok := params["arguments"].(map[string]any); ok {
				args = box
			}
		}
	}
	dir := row.Direction
	if dir == "" {
		dir = "request"
	}
	return policytest.Call{ID: row.ID, Tool: row.ToolName, Args: args, Direction: dir}
}

func findPolicy(path string) (string, error) {
	if path != "" {
		return path, nil
	}
	for _, cand := range []string{"flightgate.yaml", "testdata/policy.starter.yaml"} {
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
	}
	return "", fmt.Errorf("--policy is required (looked for ./flightgate.yaml and ./testdata/policy.starter.yaml)")
}

func parseSpeed(s string) (float64, error) {
	s = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(s), "x"))
	if s == "" {
		return 1, nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid --speed %q", s)
	}
	return v, nil
}
