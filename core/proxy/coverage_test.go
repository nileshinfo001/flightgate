package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nileshmishra/flightgate/core/policy"
	"github.com/nileshmishra/flightgate/core/protocol"
	"github.com/nileshmishra/flightgate/core/trace"
	"github.com/nileshmishra/flightgate/core/transport"
)

func TestMain(m *testing.M) {
	if os.Getenv("FLIGHTGATE_TEST_MCP") == "1" {
		if err := serveTestMCP(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func serveTestMCP() error {
	var logf *os.File
	if p := os.Getenv("FLIGHTGATE_TEST_MCP_LOG"); p != "" {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		logf = f
	}
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			if logf != nil {
				if _, werr := logf.Write(line); werr != nil {
					return werr
				}
			}
			var msg map[string]any
			if json.Unmarshal(bytes.TrimSpace(line), &msg) == nil {
				if _, ok := msg["method"]; ok && msg["id"] != nil {
					resp := map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{"ok": true}}
					b, merr := json.Marshal(resp)
					if merr != nil {
						return merr
					}
					if _, werr := os.Stdout.Write(append(b, '\n')); werr != nil {
						return werr
					}
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func TestStdioSubprocessAllowRedactDenyAndStdout(t *testing.T) {
	pol, err := policy.Load([]byte(`
version: 1
defaults:
  secret_scan:
    enabled: false
rules:
  - id: hide
    reason: hide text
    action: redact
    match:
      method: tools/call
      tool: send
    redact:
      - path: $.arguments.text
        class: custom
        replacement: '***'
  - id: deny-shell
    reason: no shell
    action: deny
    match:
      method: tools/call
      tool: shell
`))
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	logPath := filepath.Join(home, "upstream.log")
	store := openStore(t)
	var logs safeBuf
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.Command(os.Args[0])
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"TMPDIR=" + home,
		"FLIGHTGATE_TEST_MCP=1",
		"FLIGHTGATE_TEST_MCP_LOG=" + logPath,
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	clientR, clientW := io.Pipe()
	outR, outW := io.Pipe()
	defer outR.Close()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{
			Policy: pol, Store: store, Version: "test",
			ClientIn: clientR, ClientOut: outW,
			UpstreamIn: stdout, UpstreamOut: stdin,
			Log: log.New(&logs, "PROXYLOG ", 0),
		})
	}()

	secret := "raw-secret-value"
	note := strings.Repeat("keep-this-argument-", 6)
	calls := []struct {
		body    string
		wantErr bool
		check   func(t *testing.T, frame string)
	}{
		{
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`,
		},
		{
			body: `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"send","arguments":{"text":"` + secret + `","note":"` + note + `"}}}`,
		},
		{
			body:    `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell","arguments":{"command":"rm -rf /"}}}`,
			wantErr: true,
		},
	}
	out := bufio.NewReader(outR)
	for _, call := range calls {
		if err := transport.WriteFrame(clientW, []byte(call.body)); err != nil {
			t.Fatal(err)
		}
		frame, err := transport.ReadFrame(out)
		if err != nil {
			t.Fatal(err)
		}
		text := string(frame)
		if strings.Contains(text, "PROXYLOG") {
			t.Fatalf("log leaked onto stdout: %s", text)
		}
		msg, err := protocol.Parse(frame)
		if err != nil {
			t.Fatal(err)
		}
		if call.wantErr {
			if msg.Kind() != protocol.KindError {
				t.Fatalf("deny frame %s", text)
			}
			continue
		}
		if msg.Kind() != protocol.KindResponse {
			t.Fatalf("frame %s", text)
		}
	}
	upstream, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(upstream)
	if strings.Contains(got, secret) || !strings.Contains(got, "***") || !strings.Contains(got, note) {
		t.Fatalf("upstream log %s", got)
	}
	if strings.Contains(got, `"shell"`) {
		t.Fatalf("denied call reached the server: %s", got)
	}
	audits, err := store.RecentAudits(10)
	if err != nil {
		t.Fatal(err)
	}
	var sawOriginal bool
	for _, row := range audits {
		if row.ToolName == "send" && strings.Contains(row.OriginalPayload, secret) && strings.Contains(row.RedactedPayload, "***") && !strings.Contains(row.RedactedPayload, secret) {
			sawOriginal = true
		}
	}
	if !sawOriginal {
		t.Fatalf("audits %+v", audits)
	}
	_ = stdin.Close()
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	cancel()
	_ = clientW.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not stop")
	}
}

func TestApproveDenyTimeoutKeepsFullArguments(t *testing.T) {
	note := strings.Repeat("full-argument-", 10)
	secret := "hook-secret"
	pol := mustPolicy(t, `
version: 1
defaults:
  secret_scan:
    enabled: false
rules:
  - id: hide
    reason: hide token
    action: redact
    match:
      method: tools/call
      tool: git_push
    redact:
      - path: $.arguments.token
        class: custom
        replacement: '***'
  - id: wait
    reason: operator
    action: approve
    match:
      method: tools/call
      tool: git_push
    approve:
      timeout_ms: 2000
      on_timeout: deny
      hook:
        command: /usr/bin/false
`)
	store := openStore(t)
	var logs safeBuf
	h := startLogged(t, pol, store, &logs, 5*time.Millisecond, false)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"git_push","arguments":{"token":"` + secret + `","note":"` + note + `"}}}`
	if err := transport.WriteFrame(h.clientW, []byte(body)); err != nil {
		t.Fatal(err)
	}
	frame := readFrame(t, h.out)
	msg, err := protocol.Parse(frame)
	if err != nil || msg.Kind() != protocol.KindError {
		t.Fatalf("denied frame %s err %v", frame, err)
	}
	if strings.Contains(string(frame), "PROXYLOG") || strings.Contains(string(frame), secret) {
		t.Fatalf("stdout %s", frame)
	}
	select {
	case got := <-h.forwarded:
		t.Fatalf("hook denial forwarded %s", got)
	case <-time.After(150 * time.Millisecond):
	}
	sessions, err := store.Sessions(5)
	if err != nil || len(sessions) != 1 {
		t.Fatal(err)
	}
	events, err := store.Events(sessions[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	var exchange string
	for _, ev := range events {
		if ev.ToolName == "git_push" && ev.ExchangeID != "" {
			exchange = ev.ExchangeID
		}
	}
	appr, ok, err := store.ApprovalForExchange(sessions[0].ID, exchange)
	if err != nil || !ok {
		t.Fatalf("approval %v %v", ok, err)
	}
	if strings.Contains(appr.SubjectRedacted, secret) || !strings.Contains(appr.SubjectRedacted, "***") || !strings.Contains(appr.SubjectRedacted, note) {
		t.Fatalf("subject %s", appr.SubjectRedacted)
	}

	approved := mustPolicy(t, `
version: 1
defaults:
  secret_scan:
    enabled: false
rules:
  - id: hide
    reason: hide token
    action: redact
    match:
      method: tools/call
      tool: git_push
    redact:
      - path: $.arguments.token
        class: custom
        replacement: '***'
  - id: wait
    reason: operator
    action: approve
    match:
      method: tools/call
      tool: git_push
    approve:
      timeout_ms: 2000
      on_timeout: deny
`)
	store = openStore(t)
	logs = safeBuf{}
	h = startLogged(t, approved, store, &logs, 5*time.Millisecond, false)
	if err := transport.WriteFrame(h.clientW, []byte(body)); err != nil {
		t.Fatal(err)
	}
	id := waitApprovalID(t, &logs)
	row, err := store.GetApproval(id)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row.SubjectRedacted, secret) || !strings.Contains(row.SubjectRedacted, note) || !strings.Contains(row.SubjectRedacted, "***") {
		t.Fatalf("pending subject %s", row.SubjectRedacted)
	}
	ok, err = store.ResolveApproval(id, "approved", "test")
	if err != nil || !ok {
		t.Fatalf("resolve %v %v", ok, err)
	}
	forwarded := readChan(t, h.forwarded)
	if strings.Contains(string(forwarded), secret) || !strings.Contains(string(forwarded), "***") || !strings.Contains(string(forwarded), note) {
		t.Fatalf("forwarded %s", forwarded)
	}
	upMsg, err := protocol.Parse(forwarded)
	if err != nil {
		t.Fatal(err)
	}
	replyBody, err := protocol.Marshal(map[string]any{"jsonrpc": "2.0", "id": upMsg.Value["id"], "result": map[string]any{"ok": true}})
	if err != nil {
		t.Fatal(err)
	}
	if err := transport.WriteFrame(h.backW, replyBody); err != nil {
		t.Fatal(err)
	}
	reply := readFrame(t, h.out)
	if strings.Contains(string(reply), secret) || strings.Contains(string(reply), "PROXYLOG") {
		t.Fatalf("reply %s", reply)
	}

	expired := mustPolicy(t, `
version: 1
defaults:
  secret_scan:
    enabled: false
rules:
  - id: wait
    reason: operator
    action: approve
    match:
      method: tools/call
      tool: git_push
    approve:
      timeout_ms: 40
      on_timeout: deny
`)
	store = openStore(t)
	h = startLogged(t, expired, store, &safeBuf{}, 5*time.Millisecond, false)
	if err := transport.WriteFrame(h.clientW, []byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"git_push","arguments":{"note":"x"}}}`)); err != nil {
		t.Fatal(err)
	}
	frame = readFrame(t, h.out)
	msg, err = protocol.Parse(frame)
	if err != nil || msg.Kind() != protocol.KindError || !strings.Contains(string(frame), "timed out") {
		t.Fatalf("timeout frame %s err %v", frame, err)
	}
	select {
	case got := <-h.forwarded:
		t.Fatalf("expired call forwarded %s", got)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestAuditOnlyRedactAndResponseDeny(t *testing.T) {
	secret := "sk-" + strings.Repeat("d", 24)
	pol := mustPolicy(t, `
version: 1
defaults:
  secret_scan:
    enabled: true
    classes: [openai_api_key]
rules:
  - id: hide
    reason: hide key
    action: redact
    match:
      method: tools/call
      tool: send
    redact:
      - path: $.arguments.api_key
        class: openai_api_key
        replacement: '***'
  - id: block-result
    reason: poisoned output
    on: response
    action: deny
    match:
      method: tools/call
      tool: read_file
`)
	store := openStore(t)
	var logs safeBuf
	h := startLogged(t, pol, store, &logs, 0, true)
	req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send","arguments":{"api_key":"` + secret + `","note":"plain"}}}`
	if err := transport.WriteFrame(h.clientW, []byte(req)); err != nil {
		t.Fatal(err)
	}
	forwarded := readChan(t, h.forwarded)
	if !strings.Contains(string(forwarded), secret) {
		t.Fatalf("audit-only masked the live frame: %s", forwarded)
	}
	if strings.Contains(logs.String(), secret) || !strings.Contains(logs.String(), "audit-only") || !strings.Contains(logs.String(), "redact") {
		t.Fatalf("log %s", logs.String())
	}
	msg, _ := protocol.Parse(forwarded)
	b, _ := protocol.Marshal(map[string]any{"jsonrpc": "2.0", "id": msg.Value["id"], "result": map[string]any{"ok": true}})
	if err := transport.WriteFrame(h.backW, b); err != nil {
		t.Fatal(err)
	}
	reply := readFrame(t, h.out)
	if strings.Contains(string(reply), "PROXYLOG") {
		t.Fatalf("stdout %s", reply)
	}
	audits, err := store.RecentAudits(5)
	if err != nil {
		t.Fatal(err)
	}
	var sawRedact bool
	for _, row := range audits {
		if row.ToolName == "send" && row.Direction == "request" && row.AuditOnly && row.Decision == "redact" && strings.Contains(row.OriginalPayload, secret) {
			sawRedact = true
		}
	}
	if !sawRedact {
		t.Fatalf("audits %+v", audits)
	}

	store = openStore(t)
	h = startLogged(t, pol, store, &safeBuf{}, 0, false)
	if err := transport.WriteFrame(h.clientW, []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/a"}}}`)); err != nil {
		t.Fatal(err)
	}
	up := readChan(t, h.forwarded)
	upMsg, err := protocol.Parse(up)
	if err != nil {
		t.Fatal(err)
	}
	poison := "OPENAI_API_KEY=" + secret
	b, _ = protocol.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      upMsg.Value["id"],
		"result":  map[string]any{"content": poison},
	})
	if err := transport.WriteFrame(h.backW, b); err != nil {
		t.Fatal(err)
	}
	resp := readFrame(t, h.out)
	if strings.Contains(string(resp), secret) || strings.Contains(string(resp), "OPENAI_API_KEY") {
		t.Fatalf("poison returned %s", resp)
	}
	parsed, err := protocol.Parse(resp)
	if err != nil || parsed.Kind() != protocol.KindError {
		t.Fatalf("response deny %s err %v", resp, err)
	}
	rows, err := store.RecentAudits(5)
	if err != nil {
		t.Fatal(err)
	}
	var blocked bool
	for _, row := range rows {
		if row.Direction == "response" && row.Decision == "deny" && row.RuleID == "block-result" && strings.Contains(row.OriginalPayload, secret) && row.SentPayload == "" {
			blocked = true
		}
	}
	if !blocked {
		t.Fatalf("response audits %+v", rows)
	}
}

func TestHTTPUpstreamErrorPropagates(t *testing.T) {
	pol, _, err := policy.LoadFile("../../testdata/policy.starter.yaml")
	if err != nil {
		t.Fatal(err)
	}
	store := openStore(t)
	upR, upW := io.Pipe()
	backR, backW := io.Pipe()
	go func() {
		r := bufio.NewReader(backR)
		for {
			frame, err := transport.ReadFrame(r)
			if err != nil {
				return
			}
			msg, err := protocol.Parse(frame)
			if err != nil || msg.Kind() != protocol.KindRequest {
				continue
			}
			result := map[string]any{"ok": true}
			var body map[string]any
			if msg.Method == "tools/call" {
				body = map[string]any{
					"jsonrpc": "2.0",
					"id":      msg.Value["id"],
					"error":   map[string]any{"code": -32000, "message": "upstream exploded"},
				}
			} else {
				body = map[string]any{"jsonrpc": "2.0", "id": msg.Value["id"], "result": result}
			}
			b, err := protocol.Marshal(body)
			if err != nil {
				return
			}
			if err := transport.WriteFrame(upW, b); err != nil {
				return
			}
		}
	}()
	s, err := NewStream(context.Background(), HTTPConfig{
		Config: Config{
			Policy: pol, Store: store, Version: "test",
			UpstreamIn: upR, UpstreamOut: backW,
			Log: log.New(io.Discard, "", 0),
		},
		SSE: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = upW.Close()
		_ = backW.Close()
		s.Wait()
	})
	status, hdr, body := postMCP(t, ts.URL+"/mcp", initBody, nil)
	if status != http.StatusOK {
		t.Fatalf("init %d %s", status, body)
	}
	sid := hdr.Get(transport.HeaderSessionID)
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`
	status, _, body = postMCP(t, ts.URL+"/mcp", call, map[string]string{transport.HeaderSessionID: sid})
	if status != http.StatusOK || !strings.Contains(string(body), "upstream exploded") {
		t.Fatalf("status %d body %s", status, body)
	}
	del, err := http.NewRequest(http.MethodDelete, ts.URL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	del.Header.Set(transport.HeaderSessionID, sid)
	resp, err := http.DefaultClient.Do(del)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete %d", resp.StatusCode)
	}
}

type loggedProxy struct {
	clientW   io.WriteCloser
	out       *bufio.Reader
	backW     io.WriteCloser
	forwarded chan []byte
}

func startLogged(t *testing.T, pol *policy.Policy, store *trace.Store, logs io.Writer, poll time.Duration, auditOnly bool) *loggedProxy {
	t.Helper()
	clientR, clientW := io.Pipe()
	outR, outW := io.Pipe()
	upR, upW := io.Pipe()
	backR, backW := io.Pipe()
	h := &loggedProxy{
		clientW:   clientW,
		out:       bufio.NewReader(outR),
		backW:     backW,
		forwarded: make(chan []byte, 4),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	t.Cleanup(func() {
		cancel()
		_ = clientW.Close()
		_ = backW.Close()
		_ = upW.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})
	go func() {
		r := bufio.NewReader(upR)
		for {
			frame, err := transport.ReadFrame(r)
			if err != nil {
				return
			}
			h.forwarded <- append([]byte(nil), frame...)
		}
	}()
	go func() {
		done <- Run(ctx, Config{
			Policy: pol, Store: store, Version: "test", AuditOnly: auditOnly,
			ClientIn: clientR, ClientOut: outW, UpstreamIn: backR, UpstreamOut: upW,
			Log: log.New(logs, "PROXYLOG ", 0), ApprovePoll: poll,
		})
	}()
	return h
}

func mustPolicy(t *testing.T, src string) *policy.Policy {
	t.Helper()
	p, err := policy.Load([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func readFrame(t *testing.T, r *bufio.Reader) []byte {
	t.Helper()
	done := make(chan []byte, 1)
	errc := make(chan error, 1)
	go func() {
		frame, err := transport.ReadFrame(r)
		if err != nil {
			errc <- err
			return
		}
		done <- frame
	}()
	select {
	case frame := <-done:
		return frame
	case err := <-errc:
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for a frame")
	}
	return nil
}

func readChan(t *testing.T, ch <-chan []byte) []byte {
	t.Helper()
	select {
	case b := <-ch:
		return b
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for upstream")
	}
	return nil
}

func waitApprovalID(t *testing.T, logs *safeBuf) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		text := logs.String()
		const mark = "approval "
		if i := strings.Index(text, mark); i >= 0 {
			rest := text[i+len(mark):]
			id, _, _ := strings.Cut(rest, " ")
			if id != "" {
				return id
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no approval in %s", logs.String())
	return ""
}

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
