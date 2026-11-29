// Package proxy is the stdio pipeline. It evaluates policy, commits a redacted
// trace row, then forwards the frame or answers with a local JSON-RPC error.
// Stdout of a proxy process is reserved for MCP frames.
package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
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
}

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
	stderr := cfg.Log.Writer()
	if stderr == nil {
		stderr = io.Discard
	}
	cmd.Stderr = scrubWriter{w: stderr, classes: cfg.Policy.Defaults.SecretScan.Classes}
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
	argsJSON := "[]"
	command := ""
	if len(cfg.UpstreamArgs) > 0 {
		command = cfg.UpstreamArgs[0]
		argsJSON = redactArgList(cfg.UpstreamArgs, cfg.Policy.Defaults.SecretScan.Classes)
	}
	sessionID, err := cfg.Store.StartSession(trace.SessionStart{
		Transport:    "stdio",
		Command:      command,
		ArgsRedacted: argsJSON,
		PolicyHash:   cfg.PolicyHash,
		PolicyPath:   cfg.PolicyPath,
		Version:      cfg.Version,
	})
	if err != nil {
		return err
	}
	p := &Proxy{
		cfg:         cfg,
		sessionID:   sessionID,
		inflight:    map[string]flight{},
		clientOut:   &lockedWriter{w: cfg.ClientOut},
		upstreamOut: &lockedWriter{w: cfg.UpstreamOut},
	}
	var exitCode *int
	reason := "client_close"
	defer func() {
		_ = cfg.Store.EndSession(sessionID, reason, exitCode)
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

// Proxy is one running session.
type Proxy struct {
	cfg         Config
	sessionID   string
	inflight    map[string]flight
	mu          sync.Mutex
	clientOut   *lockedWriter
	upstreamOut *lockedWriter
}

type flight struct {
	exchangeID string
	method     string
	tool       string
	uri        string
	progress   string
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

func (p *Proxy) handle(ctx context.Context, origin string, frame []byte, dest *lockedWriter) error {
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
			return dest.Frame(frame)
		}
		return nil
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
	}
	started := time.Now()
	decision := spi.Apply(p.cfg.Extensions, spi.Context{
		Phase: in.Phase, Direction: in.Direction, Method: in.Method, Tool: in.Tool, URI: in.URI,
	}, p.cfg.Policy.Evaluate(in))
	latency := time.Since(started).Microseconds()

	p.noteHandshake(origin, phase, method, msg)

	bodyAny, err := protocol.Clone(msg.Value)
	if err != nil {
		return err
	}
	body := bodyAny.(map[string]any)
	var hits []redact.Hit
	if decision.Action != policy.ActionDeny {
		hits = append(hits, redact.ApplyPaths(body, decision.RedactOps)...)
	}
	hits = append(hits, redact.Scan(body, decision.SecretClasses)...)
	raw, err := protocol.Marshal(body)
	if err != nil {
		return err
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
	})
	if err != nil {
		return err
	}

	switch decision.Action {
	case policy.ActionDeny:
		return p.writeLocalError(origin, exchangeID, method, tool, msg, protocol.CodeDeny, decision)
	case policy.ActionApprove:
		if msg.Kind() != protocol.KindRequest {
			return dest.Frame(raw)
		}
		return p.approve(ctx, origin, dest, exchangeID, method, tool, uri, progress, msg, decision, raw, approvalSubjectFrom(body, method, tool))
	default:
		if msg.Kind() == protocol.KindRequest && msg.HasID {
			p.addInflight(origin, msg.IDKey(), flight{
				exchangeID: exchangeID,
				method:     method,
				tool:       tool,
				uri:        uri,
				progress:   progress,
			})
		}
		return dest.Frame(raw)
	}
}

func (p *Proxy) approve(ctx context.Context, origin string, dest *lockedWriter, exchangeID, method, tool, uri, progress string, msg protocol.Message, decision policy.Decision, raw []byte, subject string) error {
	spec := decision.Approve
	if spec == nil {
		spec = &policy.ApproveSpec{TimeoutMs: 120000, OnTimeout: policy.ActionDeny}
	}
	id, err := p.cfg.Store.CreateApproval(p.sessionID, exchangeID, decision.RuleID, decision.Reason, subject)
	if err != nil {
		return err
	}
	p.cfg.Log.Printf("approval %s waiting (%s %s): %s", id, method, tool, decision.Reason)
	resolution, err := p.waitApproval(ctx, id, spec, subject)
	if err != nil {
		return err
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
		decision.RuleID = decision.RuleID
		return p.writeLocalError(origin, exchangeID, method, tool, msg, protocol.CodeApproval, decision)
	}
	if msg.HasID {
		p.addInflight(origin, msg.IDKey(), flight{
			exchangeID: exchangeID, method: method, tool: tool, uri: uri, progress: progress,
		})
	}
	return dest.Frame(raw)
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

func (p *Proxy) writeLocalError(origin, exchangeID, method, tool string, msg protocol.Message, code int, decision policy.Decision) error {
	if !msg.HasID {
		return nil
	}
	target := method
	if tool != "" {
		target = method + " " + tool
	}
	text := fmt.Sprintf("FlightGate denied %s: %s", target, decision.Reason)
	frame, err := protocol.ErrorFrame(msg.IDRaw, code, text, string(decision.Action), decision.RuleID, decision.Reason)
	if err != nil {
		return err
	}
	reply := p.clientOut
	if origin == "server" {
		reply = p.upstreamOut
	}
	if err := reply.Frame(frame); err != nil {
		return err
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
	return err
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

type scrubWriter struct {
	w       io.Writer
	classes []string
}

func (s scrubWriter) Write(p []byte) (int, error) {
	if s.w == nil {
		return len(p), nil
	}
	cleaned := redact.ReplaceString(string(p), s.classes)
	if _, err := io.WriteString(s.w, cleaned); err != nil {
		return 0, err
	}
	return len(p), nil
}
