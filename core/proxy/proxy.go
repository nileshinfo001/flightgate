// Package proxy is the policy pipeline for stdio and Streamable HTTP.
// It evaluates policy, commits a redacted trace row, then forwards the frame
// or answers with a local JSON-RPC error. Stdio reserves stdout for MCP frames.
package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/nileshmishra/flightgate/core/policy"
	"github.com/nileshmishra/flightgate/core/protocol"
	"github.com/nileshmishra/flightgate/core/redact"
	"github.com/nileshmishra/flightgate/core/spi"
	"github.com/nileshmishra/flightgate/core/trace"
	"github.com/nileshmishra/flightgate/core/transport"
	"github.com/nileshmishra/flightgate/internal/blastradius"
	"github.com/nileshmishra/flightgate/internal/credentials"
)

// Config wires one proxy run. Set UpstreamArgs to spawn a child server, or
// set UpstreamIn and UpstreamOut to supply the upstream frames in tests.
type Config struct {
	Policy       *policy.Policy
	PolicyPath   string
	PolicyHash   string
	Store        *trace.Store
	Version      string
	ClientIn     io.Reader
	ClientOut    io.Writer
	UpstreamArgs []string
	UpstreamIn   io.Reader
	UpstreamOut  io.Writer
	Log          *log.Logger
	ApprovePoll  time.Duration
	Extensions   []spi.Extension
	// Transport is stored on the session row. Empty means stdio.
	Transport string
	// AuditOnly evaluates every rule and records the would-be gate, then forwards the original frame.
	AuditOnly bool
	// Vault swaps credential placeholders after an allow or approve. Nil disables swapping.
	Vault *credentials.Vault
	// Workspace is the blast-radius filesystem root. Empty becomes "." when a blast preview runs.
	Workspace string
	// SQLDSN is an optional read-only database for SQL blast-radius counts.
	SQLDSN string
}

const (
	// TransportStdio is the newline JSON-RPC transport.
	TransportStdio = "stdio"
	// TransportHTTP is Streamable HTTP on a single MCP endpoint.
	TransportHTTP = "streamable-http"
)

// Run proxies one session until both sides close or ctx is cancelled.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Policy == nil || cfg.Store == nil || cfg.ClientIn == nil || cfg.ClientOut == nil {
		return fmt.Errorf("proxy config is incomplete")
	}
	if cfg.Log == nil {
		cfg.Log = log.New(io.Discard, "", 0)
	}
	if cfg.ApprovePoll <= 0 {
		cfg.ApprovePoll = 200 * time.Millisecond
	}
	if cfg.Version == "" {
		cfg.Version = "0.1.0"
	}
	if err := prepare(&cfg); err != nil {
		return err
	}
	if len(cfg.UpstreamArgs) > 0 {
		return runCommand(ctx, cfg)
	}
	if cfg.UpstreamIn == nil || cfg.UpstreamOut == nil {
		return fmt.Errorf("upstream command or upstream pipes are required")
	}
	return runIO(ctx, cfg, nil)
}

func runCommand(ctx context.Context, cfg Config) error {
	cmd := exec.CommandContext(ctx, cfg.UpstreamArgs[0], cfg.UpstreamArgs[1:]...)
	if cfg.Vault != nil {
		cmd.Env = cfg.Vault.ChildEnv(os.Environ())
	}
	stderr := cfg.Log.Writer()
	if stderr == nil {
		stderr = io.Discard
	}
	cmd.Stderr = scrubWriter{w: stderr, classes: cfg.Policy.Defaults.SecretScan.Classes, vault: cfg.Vault}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	cfg.UpstreamIn = stdout
	cfg.UpstreamOut = stdin
	runErr := runIO(ctx, cfg, func() { _ = stdin.Close() })
	_ = stdin.Close()
	waitErr := cmd.Wait()
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		return runErr
	}
	if waitErr != nil {
		var exit *exec.ExitError
		if errors.As(waitErr, &exit) && exit.ExitCode() == 0 {
			return nil
		}
		if ctx.Err() != nil {
			return nil
		}
		return waitErr
	}
	return nil
}

func runIO(ctx context.Context, cfg Config, onClientEOF func()) error {
	p, err := openProxy(cfg)
	if err != nil {
		return err
	}
	var exitCode *int
	reason := "client_close"
	defer func() {
		_ = cfg.Store.EndSession(p.sessionID, reason, exitCode)
	}()

	type done struct {
		origin string
		err    error
	}
	errCh := make(chan done, 2)
	go func() {
		errCh <- done{"client", p.pump(ctx, "client", cfg.ClientIn, p.upstreamOut)}
	}()
	go func() {
		errCh <- done{"server", p.pump(ctx, "server", cfg.UpstreamIn, p.clientOut)}
	}()

	first := <-errCh
	if first.origin == "client" && onClientEOF != nil {
		onClientEOF()
	}
	if first.origin == "server" && first.err == nil {
		reason = "server_exit"
	}
	second := <-errCh
	if second.origin == "server" && second.err == nil && first.err == nil {
		reason = "server_exit"
	}
	for _, d := range []done{first, second} {
		if d.err != nil && !errors.Is(d.err, context.Canceled) {
			reason = "error"
			return d.err
		}
	}
	return nil
}

func openProxy(cfg Config) (*Proxy, error) {
	if cfg.Policy == nil || cfg.Store == nil {
		return nil, fmt.Errorf("proxy config is incomplete")
	}
	if cfg.Log == nil {
		cfg.Log = log.New(io.Discard, "", 0)
	}
	if cfg.ApprovePoll <= 0 {
		cfg.ApprovePoll = 200 * time.Millisecond
	}
	if cfg.Version == "" {
		cfg.Version = "0.1.0"
	}
	if cfg.Transport == "" {
		cfg.Transport = TransportStdio
	}
	argsJSON := "[]"
	command := ""
	if len(cfg.UpstreamArgs) > 0 {
		command = cfg.UpstreamArgs[0]
		argsJSON = redactArgList(cfg.UpstreamArgs, cfg.Policy.Defaults.SecretScan.Classes)
	}
	sessionID, err := cfg.Store.StartSession(trace.SessionStart{
		Transport:    cfg.Transport,
		Command:      command,
		ArgsRedacted: argsJSON,
		PolicyHash:   cfg.PolicyHash,
		PolicyPath:   cfg.PolicyPath,
		Version:      cfg.Version,
	})
	if err != nil {
		return nil, err
	}
	p := &Proxy{
		cfg:       cfg,
		sessionID: sessionID,
		inflight:  map[string]flight{},
	}
	if cfg.ClientOut != nil {
		p.clientOut = &lockedWriter{w: cfg.ClientOut}
	}
	if cfg.UpstreamOut != nil {
		p.upstreamOut = &lockedWriter{w: cfg.UpstreamOut}
	}
	return p, nil
}

// Proxy is one running session.
type Proxy struct {
	cfg         Config
	sessionID   string
	inflight    map[string]flight
	mu          sync.Mutex
	velocity    *policy.VelocityTracker
	clientOut   *lockedWriter
	upstreamOut *lockedWriter
}

type flight struct {
	exchangeID string
	method     string
	tool       string
	uri        string
	progress   string
	args       map[string]any
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Frame(p []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return transport.WriteFrame(l.w, p)
}

func (p *Proxy) pump(ctx context.Context, origin string, in io.Reader, dest *lockedWriter) error {
	r := bufio.NewReaderSize(in, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		frame, err := transport.ReadFrame(r)
		if errors.Is(err, transport.ErrEmpty) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := p.handle(ctx, origin, frame, dest); err != nil {
			return err
		}
	}
}

// outcome is what step decided. The caller writes reply to the origin and
// forward to the other side. Both are already redacted.
type outcome struct {
	forward []byte
	reply   []byte
	parsed  bool
	kind    protocol.Kind
	method  string
	idKey   string
	// swap is set only after an allow or an approved call. Audit-only forwards stay false.
	swap bool
}

func (p *Proxy) handle(ctx context.Context, origin string, frame []byte, dest *lockedWriter) error {
	out, err := p.step(ctx, origin, frame)
	if err != nil {
		return err
	}
	if len(out.reply) > 0 {
		w := p.clientOut
		// A denied server request is answered to the server. A denied tool
		// response is answered to the client, which is waiting on that id.
		if origin == "server" && out.kind == protocol.KindRequest {
			w = p.upstreamOut
		}
		if w == nil {
			return fmt.Errorf("no writer for local reply")
		}
		if err := w.Frame(out.reply); err != nil {
			return err
		}
	}
	if len(out.forward) > 0 {
		if dest == nil {
			return fmt.Errorf("no writer for forward")
		}
		return dest.Frame(out.forward)
	}
	return nil
}

func (p *Proxy) step(ctx context.Context, origin string, frame []byte) (outcome, error) {
	msg, err := protocol.Parse(frame)
	if err != nil {
		stored := []byte(redact.ReplaceString(string(frame), p.cfg.Policy.Defaults.SecretScan.Classes))
		_, _ = p.cfg.Store.Append(p.sessionID, trace.NewEvent{
			Direction:      directionOf(origin),
			Kind:           string(protocol.KindError),
			Payload:        stored,
			IsError:        true,
			ErrorMessage:   "invalid JSON-RPC",
			Decision:       string(p.cfg.Policy.Defaults.OnInvalidMessage),
			DecisionReason: "invalid JSON-RPC",
		})
		if p.cfg.Policy.Defaults.OnInvalidMessage == policy.ActionAllow {
			return outcome{forward: frame}, nil
		}
		return outcome{}, nil
	}

	phase := "request"
	if msg.Kind() == protocol.KindResponse || msg.Kind() == protocol.KindError {
		phase = "response"
	}
	tool, args := msg.Tool()
	uri := msg.URI()
	method := msg.Method
	exchangeID := ""
	parentID := ""

	if phase == "response" && msg.HasID {
		if fl, ok := p.take(other(origin), msg.IDKey()); ok {
			exchangeID = fl.exchangeID
			method = fl.method
			if tool == "" {
				tool = fl.tool
			}
			if uri == "" {
				uri = fl.uri
			}
			if len(args) == 0 && len(fl.args) > 0 {
				args = fl.args
			}
		}
	} else if msg.HasID && msg.Kind() == protocol.KindRequest {
		exchangeID = trace.NewID()
	} else if msg.Kind() == protocol.KindNotification {
		exchangeID = trace.NewID()
		if tok := msg.ProgressToken(); tok != "" {
			parentID = p.exchangeByProgress(tok)
		}
		if msg.Method == "notifications/cancelled" {
			if id, ok := msg.ParamsMap()["requestId"]; ok {
				if fl, ok := p.lookup(origin, idKeyFromValue(id)); ok {
					parentID = fl.exchangeID
				}
			}
		}
	}

	doc := msg.Document(tool, uri, args)
	doc["method"] = method
	in := policy.Input{
		Phase:     phase,
		Direction: directionOf(origin),
		Method:    method,
		Tool:      tool,
		URI:       uri,
		Arguments: args,
		Document:  doc,
		Observed:  p.observe(policy.Input{Phase: phase, Direction: directionOf(origin), Method: method, Tool: tool, URI: uri, Arguments: args, Document: doc}),
	}
	started := time.Now()
	decision := spi.Apply(p.cfg.Extensions, spi.Context{
		Phase: in.Phase, Direction: in.Direction, Method: in.Method, Tool: in.Tool, URI: in.URI,
	}, p.cfg.Policy.Evaluate(in))
	latency := time.Since(started).Microseconds()

	p.noteHandshake(origin, phase, method, msg)

	originalRaw, err := protocol.Marshal(msg.Value)
	if err != nil {
		return outcome{}, err
	}
	if p.cfg.Vault != nil {
		originalRaw = p.cfg.Vault.Scrub(originalRaw)
	}
	bodyAny, err := protocol.Clone(msg.Value)
	if err != nil {
		return outcome{}, err
	}
	body := bodyAny.(map[string]any)
	var hits []redact.Hit
	if decision.Action != policy.ActionDeny {
		hits = append(hits, redact.ApplyPaths(body, decision.RedactOps)...)
	}
	hits = append(hits, redact.Scan(body, decision.SecretClasses)...)
	raw, err := protocol.Marshal(body)
	if err != nil {
		return outcome{}, err
	}
	if p.cfg.Vault != nil {
		raw = p.cfg.Vault.Scrub(raw)
	}
	fp := ""
	if msg.Kind() == protocol.KindRequest {
		fp, _ = msg.Fingerprint()
	}
	isErr, errCode, errText := msg.Failure()
	decisions, redactions := rowsFor(decision, phase, latency, hits)
	progress := ""
	if msg.Kind() == protocol.KindRequest {
		progress = msg.ProgressToken()
	}
	auditOnly := p.auditOnly()
	sent := raw
	if decision.Action == policy.ActionDeny && !auditOnly {
		sent = nil
	}
	if auditOnly {
		sent = originalRaw
	}
	blastText := ""
	blastSummary := ""
	if blastradius.Needed(string(decision.Action), tool) {
		rep := blastradius.Analyze(ctx, blastradius.Input{
			Action: string(decision.Action), Tool: tool, Args: args,
			Root: p.cfg.Workspace, SQLDSN: p.cfg.SQLDSN,
		})
		blastText = rep.JSON()
		blastSummary = rep.Summary
	}
	var audit *trace.AuditRecord
	if tool != "" || method == "tools/call" || method == "resources/read" || method == "prompts/get" {
		audit = &trace.AuditRecord{
			ExchangeID:       exchangeID,
			ToolName:         tool,
			RuleEvaluation:   evaluationJSON(decision),
			PolicyHash:       p.cfg.PolicyHash,
			PolicyFile:       p.cfg.PolicyPath,
			Direction:        phase,
			OriginalPayload:  string(originalRaw),
			RedactedPayload:  string(raw),
			SentPayload:      string(sent),
			AuditOnly:        auditOnly,
			Decision:         string(decision.Action),
			RuleID:           decision.RuleID,
			RuleName:         decision.RuleName,
			MatchedCondition: decision.MatchedCondition,
			Reason:           decision.Reason,
			BlastRadiusJSON:  blastText,
		}
	}
	_, err = p.cfg.Store.Append(p.sessionID, trace.NewEvent{
		Direction:        directionOf(origin),
		Kind:             string(msg.Kind()),
		JSONRPCID:        msg.IDKey(),
		JSONRPCIDType:    msg.IDType,
		Method:           method,
		ToolName:         tool,
		ResourceURI:      uri,
		ExchangeID:       exchangeID,
		ParentExchangeID: parentID,
		ProgressToken:    progress,
		Payload:          raw,
		Fingerprint:      fp,
		RedactionCount:   len(hits),
		IsError:          isErr,
		ErrorCode:        errCode,
		ErrorMessage:     errText,
		Decision:         string(decision.Action),
		DecisionRuleID:   decision.RuleID,
		DecisionReason:   decision.Reason,
		Decisions:        decisions,
		Redactions:       redactions,
		Audit:            audit,
	})
	if err != nil {
		return outcome{}, err
	}

	done := outcome{parsed: true, kind: msg.Kind(), method: method, idKey: msg.IDKey()}
	if auditOnly {
		if decision.Action == policy.ActionDeny || decision.Action == policy.ActionApprove || decision.Action == policy.ActionRedact {
			p.cfg.Log.Printf("audit-only: would %s %s %s (%s)", decision.Action, method, tool, decision.RuleID)
		}
		if msg.Kind() == protocol.KindRequest && msg.HasID {
			p.addInflight(origin, msg.IDKey(), flight{
				exchangeID: exchangeID, method: method, tool: tool, uri: uri, progress: progress, args: copyArgs(args),
			})
		}
		done.forward = originalRaw
		return done, nil
	}
	switch decision.Action {
	case policy.ActionDeny:
		done.reply, err = p.localError(exchangeID, method, tool, msg, protocol.CodeDeny, decision)
		return done, err
	case policy.ActionApprove:
		if msg.Kind() != protocol.KindRequest {
			done.forward = raw
			return done, nil
		}
		subject := approvalSubjectFrom(body, method, tool)
		if p.cfg.Vault != nil {
			subject = string(p.cfg.Vault.Scrub([]byte(subject)))
		}
		return p.approve(ctx, origin, exchangeID, method, tool, uri, progress, msg, decision, raw, args, subject, blastSummary)
	default:
		if msg.Kind() == protocol.KindRequest && msg.HasID {
			p.addInflight(origin, msg.IDKey(), flight{
				exchangeID: exchangeID,
				method:     method,
				tool:       tool,
				uri:        uri,
				progress:   progress,
				args:       copyArgs(args),
			})
		}
		done.forward = raw
		if origin == "client" {
			done.forward = forwardBytes(p, decision, tool, raw)
			done.swap = decision.Action == policy.ActionAllow
		}
		return done, nil
	}
}

func forwardBytes(p *Proxy, decision policy.Decision, tool string, raw []byte) []byte {
	if decision.Action == policy.ActionAllow && p.cfg.Vault != nil {
		return p.cfg.Vault.Inject(raw, tool)
	}
	return raw
}

func (p *Proxy) approve(ctx context.Context, origin, exchangeID, method, tool, uri, progress string, msg protocol.Message, decision policy.Decision, raw []byte, args map[string]any, subject, blast string) (outcome, error) {
	done := outcome{parsed: true, kind: msg.Kind(), method: method, idKey: msg.IDKey()}
	spec := decision.Approve
	if spec == nil {
		spec = &policy.ApproveSpec{TimeoutMs: 120000, OnTimeout: policy.ActionDeny}
	}
	id, err := p.cfg.Store.CreateApproval(p.sessionID, exchangeID, decision.RuleID, decision.Reason, subject)
	if err != nil {
		return done, err
	}
	if blast != "" {
		p.cfg.Log.Printf("approval %s waiting (%s %s): %s impact: %s", id, method, tool, decision.Reason, blast)
	} else {
		p.cfg.Log.Printf("approval %s waiting (%s %s): %s", id, method, tool, decision.Reason)
	}
	resolution, err := p.waitApproval(ctx, id, spec, subject)
	if err != nil {
		return done, err
	}
	allow := resolution == "approved" || (resolution == "timeout" && spec.OnTimeout == policy.ActionAllow)
	if !allow {
		reason := decision.Reason
		if resolution == "timeout" {
			reason = "approval timed out"
		} else if resolution == "denied" {
			reason = "approval denied"
		}
		decision.Reason = reason
		done.reply, err = p.localError(exchangeID, method, tool, msg, protocol.CodeApproval, decision)
		return done, err
	}
	if msg.HasID {
		p.addInflight(origin, msg.IDKey(), flight{
			exchangeID: exchangeID, method: method, tool: tool, uri: uri, progress: progress, args: copyArgs(args),
		})
	}
	done.forward = raw
	if origin == "client" {
		done.swap = true
		if p.cfg.Vault != nil {
			done.forward = p.cfg.Vault.Inject(raw, tool)
		}
	}
	return done, nil
}

func (p *Proxy) waitApproval(ctx context.Context, id string, spec *policy.ApproveSpec, subject string) (string, error) {
	timeout := time.Duration(spec.TimeoutMs) * time.Millisecond
	if spec.Hook != nil {
		hctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		cmd := exec.CommandContext(hctx, spec.Hook.Command, spec.Hook.Args...)
		cmd.Stdin = strings.NewReader(subject)
		if w := p.cfg.Log.Writer(); w != nil {
			cmd.Stdout = w
			cmd.Stderr = w
		}
		err := cmd.Run()
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if hctx.Err() != nil {
				_, _ = p.cfg.Store.ResolveApproval(id, "timeout", "timeout")
				return "timeout", nil
			}
			_, _ = p.cfg.Store.ResolveApproval(id, "denied", "hook")
			return "denied", nil
		}
		_, _ = p.cfg.Store.ResolveApproval(id, "approved", "hook")
		return "approved", nil
	}
	deadline := time.Now().Add(timeout)
	for {
		row, err := p.cfg.Store.GetApproval(id)
		if err != nil {
			return "", err
		}
		if row.Resolution != "" {
			return row.Resolution, nil
		}
		if time.Now().After(deadline) {
			_, _ = p.cfg.Store.ResolveApproval(id, "timeout", "timeout")
			return "timeout", nil
		}
		timer := time.NewTimer(p.cfg.ApprovePoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case <-timer.C:
		}
	}
}

func (p *Proxy) localError(exchangeID, method, tool string, msg protocol.Message, code int, decision policy.Decision) ([]byte, error) {
	if !msg.HasID {
		return nil, nil
	}
	target := method
	if tool != "" {
		target = method + " " + tool
	}
	text := fmt.Sprintf("FlightGate denied %s: %s", target, decision.Reason)
	frame, err := protocol.ErrorFrame(msg.IDRaw, code, text, string(decision.Action), decision.RuleID, decision.Reason)
	if err != nil {
		return nil, err
	}
	c := code
	_, err = p.cfg.Store.Append(p.sessionID, trace.NewEvent{
		Direction:      "local",
		Kind:           string(protocol.KindError),
		JSONRPCID:      msg.IDKey(),
		JSONRPCIDType:  msg.IDType,
		Method:         method,
		ToolName:       tool,
		ExchangeID:     exchangeID,
		Payload:        frame,
		IsError:        true,
		ErrorCode:      &c,
		ErrorMessage:   text,
		Decision:       string(decision.Action),
		DecisionRuleID: decision.RuleID,
		DecisionReason: decision.Reason,
	})
	if err != nil {
		return nil, err
	}
	return frame, nil
}

func (p *Proxy) noteHandshake(origin, phase, method string, msg protocol.Message) {
	if method != "initialize" {
		return
	}
	var clientName, clientVersion, serverName, serverVersion, proto string
	if origin == "client" && phase == "request" {
		params := msg.ParamsMap()
		clientName, clientVersion = objectInfo(params, "clientInfo")
		proto, _ = params["protocolVersion"].(string)
	}
	if phase == "response" {
		result, _ := msg.Value["result"].(map[string]any)
		if result != nil {
			serverName, serverVersion = objectInfo(result, "serverInfo")
			if v, ok := result["protocolVersion"].(string); ok {
				proto = v
			}
		}
	}
	if clientName == "" && serverName == "" && proto == "" && clientVersion == "" && serverVersion == "" {
		return
	}
	if err := p.cfg.Store.UpdateHandshake(p.sessionID, clientName, clientVersion, serverName, serverVersion, proto); err != nil {
		p.cfg.Log.Printf("handshake update: %v", err)
	}
}

func objectInfo(m map[string]any, field string) (string, string) {
	if m == nil {
		return "", ""
	}
	box, _ := m[field].(map[string]any)
	if box == nil {
		return "", ""
	}
	name, _ := box["name"].(string)
	ver, _ := box["version"].(string)
	return name, ver
}

func rowsFor(d policy.Decision, phase string, latency int64, hits []redact.Hit) ([]trace.DecisionRow, []trace.RedactionRow) {
	var decisions []trace.DecisionRow
	for _, m := range d.Matches {
		decisions = append(decisions, trace.DecisionRow{
			Phase:          phase,
			RuleID:         m.RuleID,
			RuleSource:     m.Source,
			Action:         string(m.Action),
			Severity:       m.Severity,
			Winner:         m.Winner,
			AppliesToWire:  m.AppliesToWire,
			Reason:         m.Reason,
			MatchedPath:    m.MatchedPath,
			RedactionsJSON: m.RedactionsJSON,
			LatencyUs:      latency,
		})
	}
	var redactions []trace.RedactionRow
	for _, h := range hits {
		redactions = append(redactions, trace.RedactionRow{
			Path: h.Path, Class: h.Class, Replacement: h.Replacement, Source: h.Source,
		})
		if strings.HasPrefix(h.Source, "builtin:") {
			decisions = append(decisions, trace.DecisionRow{
				Phase:         phase,
				RuleSource:    "builtin_secret",
				Action:        string(policy.ActionRedact),
				Severity:      policy.Severity(policy.ActionRedact),
				AppliesToWire: d.Action != policy.ActionDeny,
				Reason:        "built-in secret detector " + h.Class,
				MatchedPath:   h.Path,
				LatencyUs:     latency,
			})
		}
	}
	return decisions, redactions
}

func approvalSubjectFrom(body map[string]any, method, tool string) string {
	params, _ := body["params"].(map[string]any)
	var args any
	if params != nil {
		args = params["arguments"]
	}
	encoded, err := protocol.Marshal(map[string]any{
		"method":    method,
		"tool":      tool,
		"arguments": args,
	})
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

func (p *Proxy) auditOnly() bool {
	return p.cfg.AuditOnly || p.cfg.Policy.Audit()
}

func (p *Proxy) observe(in policy.Input) map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.velocity == nil {
		p.velocity = &policy.VelocityTracker{}
	}
	return p.velocity.Observe(p.cfg.Policy, in, time.Now())
}

func copyArgs(args map[string]any) map[string]any {
	if len(args) == 0 {
		return nil
	}
	cloned, err := protocol.Clone(args)
	if err != nil {
		return args
	}
	out, _ := cloned.(map[string]any)
	return out
}

func evaluationJSON(d policy.Decision) string {
	snap := map[string]any{"rules": d.Evaluations}
	if d.Velocity != nil {
		snap["velocity"] = d.Velocity
	}
	if len(d.RedactMatches) > 0 {
		snap["redactions"] = d.RedactMatches
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return `{"rules":[]}`
	}
	return string(b)
}

func (p *Proxy) addInflight(origin, idKey string, fl flight) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.inflight[origin+"\x00"+idKey] = fl
}

func (p *Proxy) take(origin, idKey string) (flight, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := origin + "\x00" + idKey
	fl, ok := p.inflight[key]
	if ok {
		delete(p.inflight, key)
	}
	return fl, ok
}

func (p *Proxy) lookup(origin, idKey string) (flight, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fl, ok := p.inflight[origin+"\x00"+idKey]
	return fl, ok
}

func (p *Proxy) exchangeByProgress(tok string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, fl := range p.inflight {
		if fl.progress == tok {
			return fl.exchangeID
		}
	}
	return ""
}

func directionOf(origin string) string {
	if origin == "client" {
		return "c2s"
	}
	return "s2c"
}

func other(origin string) string {
	if origin == "client" {
		return "server"
	}
	return "client"
}

func idKeyFromValue(v any) string {
	b, err := protocol.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func redactArgList(args []string, classes []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = redact.ReplaceString(a, classes)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func prepare(cfg *Config) error {
	if cfg.Policy == nil {
		return nil
	}
	if cfg.Vault == nil && len(cfg.Policy.Credentials) > 0 {
		v, err := credentials.Load(cfg.Policy.Credentials, os.Environ())
		if err != nil {
			return err
		}
		cfg.Vault = v
	}
	if cfg.Workspace == "" {
		cfg.Workspace = cfg.Policy.Blast.Workspace
	}
	if cfg.Workspace == "" {
		cfg.Workspace = "."
	}
	if cfg.SQLDSN == "" {
		cfg.SQLDSN = cfg.Policy.Blast.SQLDSN
	}
	if cfg.SQLDSN == "" {
		cfg.SQLDSN = os.Getenv("FLIGHTGATE_SQL_DSN")
	}
	return nil
}

type scrubWriter struct {
	w       io.Writer
	classes []string
	vault   *credentials.Vault
}

func (s scrubWriter) Write(p []byte) (int, error) {
	if s.w == nil {
		return len(p), nil
	}
	cleaned := redact.ReplaceString(string(p), s.classes)
	if s.vault != nil {
		cleaned = string(s.vault.Scrub([]byte(cleaned)))
	}
	if _, err := io.WriteString(s.w, cleaned); err != nil {
		return 0, err
	}
	return len(p), nil
}
