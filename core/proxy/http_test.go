package proxy

import (
	"bufio"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nileshmishra/flightgate/core/policy"
	"github.com/nileshmishra/flightgate/core/protocol"
	"github.com/nileshmishra/flightgate/core/replay"
	"github.com/nileshmishra/flightgate/core/trace"
	"github.com/nileshmishra/flightgate/core/transport"
)

const initBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`

type frameLog struct {
	mu     sync.Mutex
	frames [][]byte
}

func (f *frameLog) add(b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.frames = append(f.frames, append([]byte(nil), b...))
}

func (f *frameLog) snapshot() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]byte, len(f.frames))
	copy(out, f.frames)
	return out
}

type httpFixture struct {
	ts    *httptest.Server
	store *trace.Store
	seen  *frameLog
	upW   io.WriteCloser
}

func startHTTP(t *testing.T, sse bool) *httpFixture {
	t.Helper()
	pol, _, err := policy.LoadFile("../../testdata/policy.starter.yaml")
	if err != nil {
		t.Fatal(err)
	}
	store := openStore(t)
	upR, upW := io.Pipe()
	backR, backW := io.Pipe()
	seen := &frameLog{}
	go func() {
		r := bufio.NewReader(backR)
		for {
			frame, err := transport.ReadFrame(r)
			if err != nil {
				return
			}
			seen.add(frame)
			msg, err := protocol.Parse(frame)
			if err != nil || msg.Kind() != protocol.KindRequest {
				continue
			}
			b, err := protocol.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.Value["id"],
				"result":  map[string]any{"ok": true},
			})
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
			Policy:      pol,
			PolicyPath:  "../../testdata/policy.starter.yaml",
			Store:       store,
			Version:     "test",
			UpstreamIn:  upR,
			UpstreamOut: backW,
			Log:         log.New(io.Discard, "", 0),
		},
		SSE: sse,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = upW.Close()
		_ = backR.Close()
		_ = backW.Close()
		_ = upR.Close()
		s.Wait()
	})
	return &httpFixture{ts: ts, store: store, seen: seen, upW: upW}
}

func postMCP(t *testing.T, url, body string, header map[string]string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header.Clone(), got
}

func mustInit(t *testing.T, fx *httpFixture) string {
	t.Helper()
	status, hdr, body := postMCP(t, fx.ts.URL+"/mcp", initBody, nil)
	if status != http.StatusOK {
		t.Fatalf("initialize status %d body %s", status, body)
	}
	if !strings.Contains(hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("content-type %s", hdr.Get("Content-Type"))
	}
	msg, err := protocol.Parse(body)
	if err != nil || msg.Kind() != protocol.KindResponse {
		t.Fatalf("initialize body %s err %v", body, err)
	}
	sid := hdr.Get(transport.HeaderSessionID)
	if sid == "" {
		t.Fatal("missing session id")
	}
	return sid
}

func TestHTTPInitializeSessionAndDelete(t *testing.T) {
	fx := startHTTP(t, true)
	sid := mustInit(t, fx)

	status, _, body := postMCP(t, fx.ts.URL+"/mcp", initBody, nil)
	if status != http.StatusConflict {
		t.Fatalf("second initialize %d %s", status, body)
	}

	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`
	status, _, body = postMCP(t, fx.ts.URL+"/mcp", call, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("missing session %d %s", status, body)
	}
	status, _, body = postMCP(t, fx.ts.URL+"/mcp", call, map[string]string{transport.HeaderSessionID: "nope"})
	if status != http.StatusNotFound {
		t.Fatalf("unknown session %d %s", status, body)
	}

	note := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	status, hdr, body := postMCP(t, fx.ts.URL+"/mcp", note, map[string]string{transport.HeaderSessionID: sid})
	if status != http.StatusAccepted || len(body) != 0 {
		t.Fatalf("notification %d %q", status, body)
	}
	if hdr.Get(transport.HeaderSessionID) != sid {
		t.Fatalf("notification session %q", hdr.Get(transport.HeaderSessionID))
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		found := false
		for _, frame := range fx.seen.snapshot() {
			if strings.Contains(string(frame), "notifications/initialized") {
				found = true
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("notification was not forwarded")
		}
		time.Sleep(20 * time.Millisecond)
	}

	req, err := http.NewRequest(http.MethodDelete, fx.ts.URL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(transport.HeaderSessionID, sid)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete %d", resp.StatusCode)
	}
	status, _, body = postMCP(t, fx.ts.URL+"/mcp", call, map[string]string{transport.HeaderSessionID: sid})
	if status != http.StatusNotFound {
		t.Fatalf("after delete %d %s", status, body)
	}
	next := mustInit(t, fx)
	if next == sid {
		t.Fatal("deleted session id was reused")
	}
}

func TestHTTPToolsCallAllowDenyRedactAndReplay(t *testing.T) {
	fx := startHTTP(t, true)
	sid := mustInit(t, fx)
	auth := map[string]string{
		transport.HeaderSessionID: sid,
		"Origin":                  "http://127.0.0.1:8080",
	}

	allow := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`
	status, hdr, body := postMCP(t, fx.ts.URL+"/mcp", allow, auth)
	if status != http.StatusOK {
		t.Fatalf("allow %d %s", status, body)
	}
	if !strings.Contains(hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("allow content-type %s", hdr.Get("Content-Type"))
	}
	msg, err := protocol.Parse(body)
	if err != nil || msg.Kind() != protocol.KindResponse {
		t.Fatalf("allow body %s err %v", body, err)
	}
	forwarded := false
	for _, frame := range fx.seen.snapshot() {
		if strings.Contains(string(frame), `"echo"`) {
			forwarded = true
		}
	}
	if !forwarded {
		t.Fatal("allowed call was not forwarded")
	}

	before := len(fx.seen.snapshot())
	deny := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell","arguments":{"command":"rm -rf /"}}}`
	status, _, body = postMCP(t, fx.ts.URL+"/mcp", deny, auth)
	if status != http.StatusOK {
		t.Fatalf("deny %d %s", status, body)
	}
	denied, err := protocol.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	isErr, code, _ := denied.Failure()
	if !isErr || code == nil || *code != protocol.CodeDeny {
		t.Fatalf("deny body %s", body)
	}
	time.Sleep(200 * time.Millisecond)
	if len(fx.seen.snapshot()) != before {
		t.Fatalf("denied call forwarded: %s", fx.seen.snapshot()[before:])
	}

	token := "super-secret-token"
	redactBody := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"github_create","arguments":{"token":"` + token + `"}}}`
	status, _, body = postMCP(t, fx.ts.URL+"/mcp", redactBody, auth)
	if status != http.StatusOK {
		t.Fatalf("redact %d %s", status, body)
	}
	var sawRedacted bool
	for _, frame := range fx.seen.snapshot() {
		text := string(frame)
		if strings.Contains(text, token) {
			t.Fatalf("secret forwarded: %s", text)
		}
		if strings.Contains(text, "[REDACTED:github_pat]") {
			sawRedacted = true
		}
	}
	if !sawRedacted {
		t.Fatal("redacted argument was not forwarded")
	}

	sessions, err := fx.store.Sessions(10)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, sess := range sessions {
		if sess.ID == sid {
			found = true
			if sess.Transport != TransportHTTP {
				t.Fatalf("transport %s", sess.Transport)
			}
		}
	}
	if !found {
		t.Fatal("session missing")
	}
	events, err := fx.store.Events(sid)
	if err != nil {
		t.Fatal(err)
	}
	var sawDeny, sawRedact bool
	for _, ev := range events {
		if strings.Contains(string(ev.Payload), token) {
			t.Fatalf("secret stored at seq %d", ev.Seq)
		}
		if ev.ToolName == "shell" && ev.Decision == "deny" && ev.DecisionRuleID == "deny-shell" {
			sawDeny = true
		}
		if ev.ToolName == "github_create" && ev.Decision == "redact" && ev.DecisionRuleID == "redact-github-token-arg" {
			sawRedact = true
		}
	}
	if !sawDeny || !sawRedact {
		t.Fatalf("trace decisions deny=%v redact=%v", sawDeny, sawRedact)
	}

	player, err := replay.Load(fx.store, sid)
	if err != nil {
		t.Fatal(err)
	}
	playedInit, err := player.ResponseFor([]byte(`{"jsonrpc":"2.0","id":7,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	initMsg, err := protocol.Parse(playedInit)
	if err != nil || initMsg.IDKey() != "7" || initMsg.Kind() != protocol.KindResponse {
		t.Fatalf("replay initialize %s", playedInit)
	}
	playedAllow, err := player.ResponseFor([]byte(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	allowMsg, err := protocol.Parse(playedAllow)
	if err != nil || allowMsg.IDKey() != "8" || allowMsg.Kind() != protocol.KindResponse {
		t.Fatalf("replay allow %s", playedAllow)
	}
	playedDeny, err := player.ResponseFor([]byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"shell","arguments":{"command":"rm -rf /"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	denyMsg, err := protocol.Parse(playedDeny)
	if err != nil || denyMsg.IDKey() != "9" || denyMsg.Kind() != protocol.KindError {
		t.Fatalf("replay deny %s", playedDeny)
	}
	playedRedact, err := player.ResponseFor([]byte(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"github_create","arguments":{"token":"` + token + `"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	redactMsg, err := protocol.Parse(playedRedact)
	if err != nil || redactMsg.IDKey() != "10" || redactMsg.Kind() != protocol.KindResponse {
		t.Fatalf("replay redact %s", playedRedact)
	}
	if strings.Contains(string(playedRedact), token) {
		t.Fatalf("replay stored the secret: %s", playedRedact)
	}
}

func TestHTTPStreamAndOrigin(t *testing.T) {
	fx := startHTTP(t, true)
	req, err := http.NewRequest(http.MethodPost, fx.ts.URL+"/mcp", strings.NewReader(initBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://evil.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("origin status %d", resp.StatusCode)
	}

	sid := mustInit(t, fx)
	sseBody := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"echo","arguments":{"text":"stream"}}}`
	status, hdr, body := postMCP(t, fx.ts.URL+"/mcp", sseBody, map[string]string{
		transport.HeaderSessionID: sid,
		"Accept":                  "text/event-stream",
	})
	if status != http.StatusOK || !strings.Contains(hdr.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("sse post %d %s body %s", status, hdr.Get("Content-Type"), body)
	}
	if !strings.Contains(string(body), "event: message") || !strings.Contains(string(body), `"ok":true`) && !strings.Contains(string(body), `"ok": true`) {
		t.Fatalf("sse body %s", body)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fx.ts.URL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	getReq.Header.Set(transport.HeaderSessionID, sid)
	getReq.Header.Set("Accept", "text/event-stream")
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !strings.Contains(getResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("get %d %s", getResp.StatusCode, getResp.Header.Get("Content-Type"))
	}
	got := make(chan string, 1)
	go func() {
		r := bufio.NewReader(getResp.Body)
		var data strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "data:") {
				data.WriteString(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
			if strings.TrimSpace(line) == "" && data.Len() > 0 {
				got <- data.String()
				return
			}
		}
	}()
	note := []byte(`{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"hi"}}`)
	if err := transport.WriteFrame(fx.upW, note); err != nil {
		t.Fatal(err)
	}
	select {
	case raw := <-got:
		if !strings.Contains(raw, "hi") {
			t.Fatalf("sse event %s", raw)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("GET SSE timed out")
	}

	off := startHTTP(t, false)
	getOff, err := http.NewRequest(http.MethodGet, off.ts.URL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	offResp, err := http.DefaultClient.Do(getOff)
	if err != nil {
		t.Fatal(err)
	}
	offResp.Body.Close()
	if offResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("disabled sse %d", offResp.StatusCode)
	}
}
