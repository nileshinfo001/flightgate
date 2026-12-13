package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/nileshmishra/flightgate/core/policy"
	"github.com/nileshmishra/flightgate/core/proxy"
	"github.com/nileshmishra/flightgate/core/replay"
	"github.com/nileshmishra/flightgate/core/trace"
	"github.com/nileshmishra/flightgate/core/transport"
)

const version = "0.3.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, version)
		return 0
	case "help", "--help", "-h":
		usage(stderr)
		return 0
	case "proxy":
		return cmdProxy(args[1:], stderr)
	case "policy":
		return cmdPolicy(args[1:], stdout, stderr)
	case "explain":
		return cmdExplain(args[1:], stdout, stderr)
	case "wrap", "init":
		return cmdWrap(args[1:], stdout, stderr)
	case "unwrap":
		return cmdUnwrap(args[1:], stdout, stderr)
	case "approve":
		return cmdApprove(args[1:], false, stderr)
	case "deny":
		return cmdApprove(args[1:], true, stderr)
	case "trace":
		return cmdTrace(args[1:], stdout, stderr)
	case "replay":
		return cmdReplay(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintf(w, `flightgate %s
local MCP policy firewall and replay debugger

  flightgate proxy --policy policy.yaml [--db PATH] [--transport stdio|http] [--listen 127.0.0.1:8080] [--path /mcp] [--sse] [--audit-only] [--upstream-url URL] -- server-command [args...]
  flightgate policy check --policy policy.yaml
  flightgate policy test [--policy FILE] [--tool NAME --args JSON | --trace FILE | --last N] [--old-policy FILE] [--json]
  flightgate explain (--last | --last-denied | ID) [--json]
  flightgate approve [--db PATH] ID
  flightgate deny [--db PATH] ID
  flightgate trace [--session ID] [--tool NAME] [--decision ALLOW|DENY|APPROVE|REDACT]
  flightgate replay --session ID [--policy FILE] [--db PATH]
  flightgate replay demo-incident [--speed 1x] [--json] [--no-color]
  flightgate wrap --policy FILE [--config PATH] [--all] [--skip-check] [--force] [--scanner CMD]
  flightgate unwrap [--config PATH]
  flightgate version

Proxy mode writes MCP frames to stdout only. Logs go to stderr.
`, version)
}

func cmdProxy(args []string, stderr io.Writer) int {
	if proxyHelp(args) {
		args = []string{"--help", "--", "true"}
	}
	flagArgs, cmd, ok := splitDash(args)
	if !ok || len(cmd) == 0 {
		fmt.Fprintln(stderr, "proxy requires -- and an upstream command")
		return 2
	}
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "", "path to policy.yaml")
	dbPath := fs.String("db", defaultDB(), "sqlite database path")
	transportName := fs.String("transport", "stdio", "client transport: stdio or http")
	listen := fs.String("listen", "127.0.0.1:8080", "loopback address for --transport http")
	mcpPath := fs.String("path", "/mcp", "HTTP path of the MCP endpoint")
	sse := fs.Bool("sse", true, "enable GET SSE when --transport http")
	auditOnly := fs.Bool("audit-only", false, "record decisions without blocking or redacting live traffic")
	upstreamURL := fs.String("upstream-url", "", "optional remote MCP URL; placeholders are swapped only after allow or approve")
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if *policyPath == "" {
		fmt.Fprintln(stderr, "--policy is required")
		return 2
	}
	switch *transportName {
	case "stdio", "http":
	default:
		fmt.Fprintln(stderr, "--transport must be stdio or http")
		return 2
	}
	if *transportName == "http" {
		if _, err := transport.NormalizeListen(*listen); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	pol, raw, err := policy.LoadFile(*policyPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	store, err := trace.Open(*dbPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer store.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := log.New(stderr, "flightgate ", log.LstdFlags)
	cfg := proxy.Config{
		Policy:       pol,
		PolicyPath:   *policyPath,
		PolicyHash:   policy.Hash(raw),
		Store:        store,
		Version:      version,
		UpstreamArgs: cmd,
		Log:          logger,
		AuditOnly:    *auditOnly,
	}
	if *transportName == "http" {
		err = proxy.ListenAndServe(ctx, proxy.HTTPConfig{
			Config:      cfg,
			Listen:      *listen,
			Path:        *mcpPath,
			SSE:         *sse,
			UpstreamURL: *upstreamURL,
		})
	} else {
		cfg.ClientIn = os.Stdin
		cfg.ClientOut = os.Stdout
		err = proxy.Run(ctx, cfg)
	}
	if err != nil && ctx.Err() == nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func cmdPolicy(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: flightgate policy check|test")
		return 2
	}
	if args[0] == "test" {
		return cmdPolicyTest(args[1:], stdout, stderr)
	}
	if args[0] != "check" {
		fmt.Fprintln(stderr, "usage: flightgate policy check|test")
		return 2
	}
	fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "", "path to policy.yaml")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *policyPath == "" {
		fmt.Fprintln(stderr, "--policy is required")
		return 2
	}
	pol, raw, err := policy.LoadFile(*policyPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "ok %s rules=%d hash=%s\n", pol.Name, len(pol.Rules), policy.Hash(raw))
	return 0
}

func cmdApprove(args []string, deny bool, stderr io.Writer) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", defaultDB(), "sqlite database path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "an approval id is required")
		return 2
	}
	store, err := trace.Open(*dbPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer store.Close()
	resolution := "approved"
	if deny {
		resolution = "denied"
	}
	ok, err := store.ResolveApproval(fs.Arg(0), resolution, "cli")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !ok {
		fmt.Fprintln(stderr, "approval was already resolved or does not exist")
		return 1
	}
	if !deny {
		if rows, err := store.FindAudits(fs.Arg(0), ""); err == nil && len(rows) > 0 && rows[0].OriginalPayload != "" {
			fmt.Fprintf(os.Stdout, "original %s\n", rows[0].OriginalPayload)
		}
	}
	return 0
}

func cmdTrace(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return cmdTraceFilter(args, stdout, stderr)
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("trace list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", defaultDB(), "sqlite database path")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		store, err := trace.Open(*dbPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer store.Close()
		sessions, err := store.Sessions(50)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		for _, s := range sessions {
			fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\t%s\n", s.ID, s.StartedAt, s.Transport, s.ClientName, s.ServerName)
		}
		return 0
	case "show":
		fs := flag.NewFlagSet("trace show", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", defaultDB(), "sqlite database path")
		session := fs.String("session", "", "session id")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *session == "" {
			fmt.Fprintln(stderr, "--session is required")
			return 2
		}
		return printSession(stdout, stderr, *dbPath, *session)
	default:
		fmt.Fprintln(stderr, "usage: flightgate trace list|show")
		return 2
	}
}

func cmdReplay(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "demo-incident" {
		return cmdDemo(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", defaultDB(), "sqlite database path")
	session := fs.String("session", "", "session id")
	policyPath := fs.String("policy", "", "re-evaluate recorded calls against this policy")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *session == "" {
		fmt.Fprintln(stderr, "--session is required")
		return 2
	}
	store, err := trace.Open(*dbPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer store.Close()
	player, err := replay.Load(store, *session)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "playback %s events=%d\n", *session, player.Len())
	events, err := store.Events(*session)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	for _, ev := range events {
		fmt.Fprintf(stdout, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			ev.Seq, ev.Direction, ev.Kind, ev.Method, ev.ToolName, ev.Decision, ev.DecisionRuleID)
	}
	if *policyPath != "" {
		if err := printReplayDiff(stdout, events, *policyPath); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	return 0
}

func printSession(stdout, stderr io.Writer, dbPath, session string) int {
	store, err := trace.Open(dbPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer store.Close()
	events, err := store.Events(session)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if len(events) == 0 {
		if _, err := store.Sessions(1000); err == nil {
			fmt.Fprintln(stderr, "no events for session")
		}
	}
	for _, ev := range events {
		fmt.Fprintf(stdout, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			ev.Seq, ev.Direction, ev.Kind, ev.Method, ev.ToolName, ev.Decision, ev.DecisionRuleID)
	}
	return 0
}

func defaultDB() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "flightgate.db"
	}
	return filepath.Join(home, ".flightgate", "flightgate.db")
}

func proxyHelp(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "-help" || a == "--help" {
			return true
		}
	}
	return false
}

func splitDash(args []string) (flags, cmd []string, ok bool) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:], true
		}
	}
	return args, nil, false
}
