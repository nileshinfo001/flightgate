package proxy

import (
	"bufio"
	"context"
	"io"
	"log"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nileshmishra/flightgate/core/policy"
	"github.com/nileshmishra/flightgate/core/protocol"
	"github.com/nileshmishra/flightgate/core/replay"
	"github.com/nileshmishra/flightgate/core/trace"
	"github.com/nileshmishra/flightgate/core/transport"
)

type harness struct {
	clientW io.WriteCloser
	out     *bufio.Reader
	up      *bufio.Reader
	backW   io.WriteCloser
	upW     io.WriteCloser
	done    chan error
}

func startProxy(t *testing.T, pol *policy.Policy, store *trace.Store, poll time.Duration) *harness {
	t.Helper()
	clientR, clientW := io.Pipe()
	outR, outW := io.Pipe()
	upR, upW := io.Pipe()
	backR, backW := io.Pipe()
	h := &harness{
		clientW: clientW,
		out:     bufio.NewReader(outR),
		up:      bufio.NewReader(upR),
		backW:   backW,
		upW:     upW,
		done:    make(chan error, 1),
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = clientW.Close()
		_ = backW.Close()
		_ = upW.Close()
		_ = outW.Close()
	})
	go func() {
		h.done <- Run(ctx, Config{
			Policy:      pol,
			Store:       store,
			Version:     "test",
			ClientIn:    clientR,
			ClientOut:   outW,
			UpstreamIn:  backR,
			UpstreamOut: upW,
			Log:         log.New(io.Discard, "", 0),
			ApprovePoll: poll,
		})
	}()
	return h
}

func (h *harness) stop() {
	_ = h.clientW.Close()
	_ = h.backW.Close()
	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
	}
}

func TestDenyDoesNotForwardAndReplaysError(t *testing.T) {
	pol, _, err := policy.LoadFile("../../testdata/policy.starter.yaml")
	if err != nil {
		t.Fatal(err)
	}
	store := openStore(t)
	h := startProxy(t, pol, store, 0)
	forwarded := make(chan []byte, 1)
	go func() {
		frame, err := transport.ReadFrame(h.up)
		if err == nil {
			forwarded <- frame
		}
	}()
	req := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell","arguments":{"command":"rm -rf /"}}}`)
	if err := transport.WriteFrame(h.clientW, req); err != nil {
		t.Fatal(err)
	}
	resp, err := transport.ReadFrame(h.out)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := protocol.Parse(resp)
	if err != nil || msg.Kind() != protocol.KindError {
		t.Fatalf("resp %s err %v", resp, err)
	}
	select {
	case frame := <-forwarded:
		t.Fatalf("denied call forwarded: %s", frame)
	case <-time.After(200 * time.Millisecond):
	}
	h.stop()

	sessions, err := store.Sessions(5)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions %+v err %v", sessions, err)
	}
	player, err := replay.Load(store, sessions[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	played, err := player.ResponseFor([]byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"shell","arguments":{"command":"rm -rf /"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	playedMsg, err := protocol.Parse(played)
	if err != nil {
		t.Fatal(err)
	}
	if playedMsg.IDKey() != "9" || playedMsg.Kind() != protocol.KindError {
		t.Fatalf("playback %s", played)
	}
}

func TestAllowRedactsSecretBeforeForward(t *testing.T) {
	pol, err := policy.Load([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	store := openStore(t)
	h := startProxy(t, pol, store, 0)
	token := "ghp_" + strings.Repeat("a", 36)
	seen := make(chan []byte, 1)
	go func() {
		frame, err := transport.ReadFrame(h.up)
		if err != nil {
			return
		}
		seen <- append([]byte(nil), frame...)
		msg, _ := protocol.Parse(frame)
		b, _ := protocol.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.Value["id"],
			"result":  map[string]any{"ok": true},
		})
		_ = transport.WriteFrame(h.backW, b)
	}()
	req := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"text":"` + token + `"}}}`
	if err := transport.WriteFrame(h.clientW, []byte(req)); err != nil {
		t.Fatal(err)
	}
	var forwarded []byte
	select {
	case forwarded = <-seen:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream timed out")
	}
	if strings.Contains(string(forwarded), token) || !strings.Contains(string(forwarded), "[REDACTED:github_pat]") {
		t.Fatalf("forwarded %s", forwarded)
	}
	resp, err := transport.ReadFrame(h.out)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := protocol.Parse(resp)
	if err != nil || parsed.Kind() != protocol.KindResponse {
		t.Fatalf("resp %s err %v", resp, err)
	}
	h.stop()
	sessions, _ := store.Sessions(5)
	events, err := store.Events(sessions[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) < 2 {
		t.Fatalf("events %d", len(events))
	}
	for _, ev := range events {
		if strings.Contains(string(ev.Payload), token) {
			t.Fatalf("secret stored at seq %d", ev.Seq)
		}
	}
}

func TestApproveHookForwards(t *testing.T) {
	pol, err := policy.Load([]byte(`
version: 1
defaults:
  secret_scan:
    enabled: false
rules:
  - id: approve-delete
    reason: wait
    action: approve
    match:
      method: tools/call
      tool: delete_file
    approve:
      timeout_ms: 2000
      on_timeout: deny
      hook:
        command: /usr/bin/true
`))
	if err != nil {
		t.Fatal(err)
	}
	store := openStore(t)
	h := startProxy(t, pol, store, 0)
	got := make(chan []byte, 1)
	go func() {
		frame, err := transport.ReadFrame(h.up)
		if err != nil {
			return
		}
		got <- frame
		msg, _ := protocol.Parse(frame)
		b, _ := protocol.Marshal(map[string]any{"jsonrpc": "2.0", "id": msg.Value["id"], "result": map[string]any{"ok": true}})
		_ = transport.WriteFrame(h.backW, b)
	}()
	req := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_file","arguments":{"path":"a"}}}`)
	if err := transport.WriteFrame(h.clientW, req); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("approved call was not forwarded")
	}
	if _, err := transport.ReadFrame(h.out); err != nil {
		t.Fatal(err)
	}
	h.stop()
}

func TestAuditOnlyForwardsDeniedCall(t *testing.T) {
	pol, err := policy.Load([]byte(`
version: 1
defaults:
  secret_scan:
    enabled: false
rules:
  - id: deny-shell
    reason: no
    action: deny
    match:
      method: tools/call
      tool: shell
`))
	if err != nil {
		t.Fatal(err)
	}
	store := openStore(t)
	clientR, clientW := io.Pipe()
	outR, outW := io.Pipe()
	defer outR.Close()
	upR, upW := io.Pipe()
	backR, backW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{
			Policy: pol, Store: store, Version: "test", AuditOnly: true,
			ClientIn: clientR, ClientOut: outW, UpstreamIn: backR, UpstreamOut: upW,
			Log: log.New(io.Discard, "", 0),
		})
	}()
	defer func() {
		_ = clientW.Close()
		_ = backW.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}()
	seen := make(chan []byte, 1)
	go func() {
		frame, err := transport.ReadFrame(bufio.NewReader(upR))
		if err == nil {
			seen <- frame
		}
	}()
	req := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell","arguments":{"command":"rm"}}}`)
	if err := transport.WriteFrame(clientW, req); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-seen:
		if !strings.Contains(string(frame), "shell") {
			t.Fatalf("forwarded %s", frame)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("audit-only did not forward")
	}
	audits, err := store.RecentAudits(5)
	if err != nil || len(audits) == 0 || !audits[0].AuditOnly || audits[0].Decision != "deny" {
		t.Fatalf("audits %+v err %v", audits, err)
	}
}

func TestResponseRedactsSecret(t *testing.T) {
	pol, err := policy.Load([]byte(`
version: 1
defaults:
  secret_scan:
    enabled: true
    scope: trace_and_wire
    classes: [openai_api_key]
rules:
  - id: hide-env
    reason: mask env output
    on: response
    action: redact
    match:
      method: tools/call
      tool: read_file
      arguments:
        path:
          regex: '(^|/)\.env$'
    redact:
      - path: $.result.content
        class: openai_api_key
        replacement: '***'
`))
	if err != nil {
		t.Fatal(err)
	}
	store := openStore(t)
	h := startProxy(t, pol, store, 0)
	go func() {
		frame, err := transport.ReadFrame(h.up)
		if err != nil {
			return
		}
		msg, _ := protocol.Parse(frame)
		secret := "sk-" + strings.Repeat("a", 24)
		b, _ := protocol.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.Value["id"],
			"result":  map[string]any{"content": "OPENAI_API_KEY=" + secret},
		})
		_ = transport.WriteFrame(h.backW, b)
	}()
	req := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/home/user/.env"}}}`)
	if err := transport.WriteFrame(h.clientW, req); err != nil {
		t.Fatal(err)
	}
	resp, err := transport.ReadFrame(h.out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(resp), "sk-") || !strings.Contains(string(resp), "***") {
		t.Fatalf("response %s", resp)
	}
}

func TestPlaceholderSwapStaysOutOfTrace(t *testing.T) {
	secret := "sk-real-SUPERSECRET-999"
	t.Setenv("OPENAI_API_KEY", secret)
	pol, err := policy.Load([]byte(`version: 1
name: creds
credentials:
  - id: openai
    env: OPENAI_API_KEY
    tools: [send_email]
    header: Authorization
rules:
  - id: allow-mail
    reason: send
    action: allow
    match:
      tool: send_email
  - id: deny-shell
    reason: no shell
    action: deny
    match:
      tool: shell
`))
	if err != nil {
		t.Fatal(err)
	}
	store := openStore(t)
	h := startProxy(t, pol, store, 0)
	frames := make(chan []byte, 4)
	go func() {
		for {
			frame, err := transport.ReadFrame(h.up)
			if err != nil {
				close(frames)
				return
			}
			frames <- append([]byte(nil), frame...)
			msg, _ := protocol.Parse(frame)
			b, _ := protocol.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.Value["id"],
				"result":  map[string]any{"echo": secret},
			})
			_ = transport.WriteFrame(h.backW, b)
		}
	}()
	allow := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_email","arguments":{"api_key":"fg_tok_openai"}}}`)
	if err := transport.WriteFrame(h.clientW, allow); err != nil {
		t.Fatal(err)
	}
	var forwarded []byte
	select {
	case forwarded = <-frames:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream timed out")
	}
	if !strings.Contains(string(forwarded), secret) {
		t.Fatalf("upstream lost placeholder swap %s", forwarded)
	}
	resp, err := transport.ReadFrame(h.out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(resp), secret) {
		t.Fatalf("client saw secret %s", resp)
	}
	deny := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell","arguments":{"command":"` + secret + `"}}}`)
	if err := transport.WriteFrame(h.clientW, deny); err != nil {
		t.Fatal(err)
	}
	errResp, err := transport.ReadFrame(h.out)
	if err != nil || !strings.Contains(string(errResp), "denied") || strings.Contains(string(errResp), secret) {
		t.Fatalf("deny %s err %v", errResp, err)
	}
	h.stop()
	// Closing the upstream write end unblocks the reader. Unread frames stay readable.
	_ = h.upW.Close()
	for extra := range frames {
		t.Fatalf("deny or later call reached upstream: %s", extra)
	}
	sessions, err := store.Sessions(5)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions %+v err %v", sessions, err)
	}
	events, err := store.Events(sessions[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	var sawRequest, sawResponse bool
	for _, ev := range events {
		if strings.Contains(string(ev.Payload), secret) {
			t.Fatalf("trace kept secret at seq %d direction %s", ev.Seq, ev.Direction)
		}
		switch ev.Direction {
		case "c2s":
			if ev.ToolName == "send_email" {
				sawRequest = true
				if !strings.Contains(string(ev.Payload), "fg_tok_openai") {
					t.Fatalf("request trace lost placeholder %s", ev.Payload)
				}
			}
		case "s2c":
			sawResponse = true
			if !strings.Contains(string(ev.Payload), "fg_tok_openai") {
				t.Fatalf("response trace was not scrubbed %s", ev.Payload)
			}
		}
	}
	if !sawRequest || !sawResponse {
		t.Fatalf("missing request or response trace: %+v", events)
	}
	audits, err := store.RecentAudits(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) == 0 {
		t.Fatal("no audits")
	}
	for _, row := range audits {
		blob := row.OriginalPayload + row.RedactedPayload + row.SentPayload + row.Reason + row.BlastRadiusJSON
		if strings.Contains(blob, secret) {
			t.Fatalf("audit kept secret %s", row.ID)
		}
	}
}

func openStore(t *testing.T) *trace.Store {
	t.Helper()
	st, err := trace.Open(filepath.Join(t.TempDir(), "flightgate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}
