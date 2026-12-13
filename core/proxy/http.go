package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/nileshmishra/flightgate/core/protocol"
	"github.com/nileshmishra/flightgate/core/transport"
	"github.com/nileshmishra/flightgate/internal/credentials"
)

// HTTPConfig is one Streamable HTTP listener in front of a stdio upstream.
type HTTPConfig struct {
	Config
	// Listen is host:port. Empty becomes 127.0.0.1:8080. Non-loopback is rejected.
	Listen string
	// Path is the single MCP endpoint. Empty becomes /mcp.
	Path string
	// SSE enables GET on Path. When false, GET returns 405.
	SSE bool
	// UpstreamURL is an optional remote MCP endpoint. When set, an allowed
	// request is posted there with credential placeholders swapped. TLS uses
	// the process default trust store. FlightGate does not install a CA.
	UpstreamURL string
}

// Stream is a Streamable HTTP session owner. One listener keeps one MCP
// session at a time and one upstream child.
type Stream struct {
	cfg         HTTPConfig
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	proxy       *Proxy
	mcpID       string
	waiters     map[string]chan []byte
	subs        []chan []byte
	upstreamIn  io.Reader
	upstreamOut io.Writer
	upMu        sync.Mutex
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	wg          sync.WaitGroup
	once        sync.Once
}

// NewStream starts the upstream reader. Close or Wait releases it.
func NewStream(ctx context.Context, cfg HTTPConfig) (*Stream, error) {
	if cfg.Policy == nil || cfg.Store == nil {
		return nil, fmt.Errorf("proxy config is incomplete")
	}
	if cfg.Path == "" {
		cfg.Path = "/mcp"
	}
	if !strings.HasPrefix(cfg.Path, "/") {
		cfg.Path = "/" + cfg.Path
	}
	cfg.Transport = TransportHTTP
	if cfg.Log == nil {
		cfg.Log = log.New(io.Discard, "", 0)
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &Stream{
		cfg:     cfg,
		ctx:     ctx,
		cancel:  cancel,
		waiters: map[string]chan []byte{},
	}
	if err := prepare(&s.cfg.Config); err != nil {
		cancel()
		return nil, err
	}
	if err := s.startUpstream(); err != nil {
		cancel()
		return nil, err
	}
	s.wg.Add(1)
	go s.readLoop()
	return s, nil
}

// ListenAndServe binds a loopback address and serves until ctx is cancelled.
func ListenAndServe(ctx context.Context, cfg HTTPConfig) error {
	addr, err := transport.NormalizeListen(cfg.Listen)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s, err := NewStream(ctx, cfg)
	if err != nil {
		return err
	}
	defer s.Close()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.cfg.Log.Printf("streamable http on %s%s", ln.Addr().String(), s.cfg.Path)
	srv := &http.Server{
		Handler:           s.Handler(),
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	select {
	case <-ctx.Done():
		shut, cancelShut := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(shut)
		cancelShut()
		err = <-errCh
	case err = <-errCh:
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Handler is the single MCP endpoint.
func (s *Stream) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

// Close cancels the listener context and ends an open MCP session.
// When this process owns the upstream child, Close waits for it to exit.
func (s *Stream) Close() {
	s.once.Do(func() {
		s.cancel()
		if s.stdin != nil {
			_ = s.stdin.Close()
		}
		s.endSession("client_close")
		if s.cmd != nil {
			_ = s.cmd.Wait()
			s.wg.Wait()
		}
	})
}

// Wait blocks until the upstream reader returns. Tests close the upstream
// pipe first so the reader can observe EOF.
func (s *Stream) Wait() {
	s.wg.Wait()
}

func (s *Stream) startUpstream() error {
	if len(s.cfg.UpstreamArgs) > 0 {
		cmd := exec.CommandContext(s.ctx, s.cfg.UpstreamArgs[0], s.cfg.UpstreamArgs[1:]...)
		if s.cfg.Vault != nil {
			cmd.Env = s.cfg.Vault.ChildEnv(os.Environ())
		}
		stderr := s.cfg.Log.Writer()
		if stderr == nil {
			stderr = io.Discard
		}
		cmd.Stderr = scrubWriter{w: stderr, classes: s.cfg.Policy.Defaults.SecretScan.Classes, vault: s.cfg.Vault}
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
		s.cmd = cmd
		s.stdin = stdin
		s.upstreamIn = stdout
		s.upstreamOut = stdin
		return nil
	}
	if s.cfg.UpstreamIn == nil || s.cfg.UpstreamOut == nil {
		return fmt.Errorf("upstream command or upstream pipes are required")
	}
	s.upstreamIn = s.cfg.UpstreamIn
	s.upstreamOut = s.cfg.UpstreamOut
	return nil
}

func (s *Stream) readLoop() {
	defer s.wg.Done()
	r := bufio.NewReaderSize(s.upstreamIn, 64*1024)
	for {
		if s.ctx.Err() != nil {
			return
		}
		frame, err := transport.ReadFrame(r)
		if errors.Is(err, transport.ErrEmpty) {
			continue
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) && s.ctx.Err() == nil {
				s.cfg.Log.Printf("upstream read: %v", err)
			}
			s.endSession("server_exit")
			return
		}
		p := s.current()
		if p == nil {
			continue
		}
		out, err := p.step(s.ctx, "server", frame)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			s.cfg.Log.Printf("upstream frame: %v", err)
			continue
		}
		if len(out.reply) > 0 {
			if out.kind == protocol.KindRequest {
				if err := s.writeUpstream(out.reply); err != nil && s.ctx.Err() == nil {
					s.cfg.Log.Printf("upstream reply: %v", err)
				}
			} else {
				s.deliver(out.reply)
			}
		}
		if len(out.forward) > 0 {
			s.deliver(out.forward)
		}
	}
}

func (s *Stream) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != s.cfg.Path {
		http.NotFound(w, r)
		return
	}
	if !transport.OriginAllowed(r.Header.Get("Origin")) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	switch r.Method {
	case http.MethodPost:
		s.servePOST(w, r)
	case http.MethodGet:
		s.serveGET(w, r)
	case http.MethodDelete:
		s.serveDELETE(w, r)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Stream) servePOST(w http.ResponseWriter, r *http.Request) {
	if !jsonContent(r) {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	body, err := readBody(w, r)
	if err != nil {
		return
	}
	if len(bytes.TrimSpace(body)) == 0 {
		http.Error(w, "empty body", http.StatusBadRequest)
		return
	}
	msg, parseErr := protocol.Parse(body)
	if parseErr == nil && msg.Method == "initialize" && msg.Kind() == protocol.KindRequest {
		s.serveInitialize(w, r, body)
		return
	}
	if !s.allowSession(w, r) {
		return
	}
	sse := false
	if parseErr == nil && msg.Kind() == protocol.KindRequest {
		var ok bool
		sse, ok = acceptMode(r)
		if !ok {
			http.Error(w, "Accept must include application/json or text/event-stream", http.StatusNotAcceptable)
			return
		}
	}
	s.serveClient(w, r, body, sse)
}

func (s *Stream) serveInitialize(w http.ResponseWriter, r *http.Request, body []byte) {
	sse, ok := acceptMode(r)
	if !ok {
		http.Error(w, "Accept must include application/json or text/event-stream", http.StatusNotAcceptable)
		return
	}
	s.mu.Lock()
	busy := s.proxy != nil
	s.mu.Unlock()
	if busy {
		http.Error(w, "session already active", http.StatusConflict)
		return
	}
	p, err := openProxy(s.cfg.Config)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	if s.proxy != nil {
		s.mu.Unlock()
		_ = s.cfg.Store.EndSession(p.sessionID, "conflict", nil)
		http.Error(w, "session already active", http.StatusConflict)
		return
	}
	s.proxy = p
	s.mu.Unlock()

	out, err := p.step(r.Context(), "client", body)
	if err != nil {
		s.endSession("error")
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(out.reply) > 0 || len(out.forward) == 0 {
		s.endSession("denied")
		if len(out.reply) > 0 {
			s.writeMessage(w, out.reply, sse)
			return
		}
		http.Error(w, "invalid initialize", http.StatusBadRequest)
		return
	}
	payload, status := s.roundTrip(r.Context(), out.idKey, out.forward)
	if status != 0 {
		s.endSession("error")
		http.Error(w, http.StatusText(status), status)
		return
	}
	s.mu.Lock()
	if s.proxy == p {
		s.mcpID = p.sessionID
	}
	s.mu.Unlock()
	s.writeMessage(w, payload, sse)
}

func (s *Stream) serveClient(w http.ResponseWriter, r *http.Request, body []byte, sse bool) {
	p := s.current()
	if p == nil {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	out, err := p.step(r.Context(), "client", body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !out.parsed {
		if len(out.forward) > 0 {
			if err := s.writeUpstream(out.forward); err != nil {
				http.Error(w, "upstream write failed", http.StatusBadGateway)
				return
			}
			s.writeAccepted(w)
			return
		}
		http.Error(w, "invalid JSON-RPC", http.StatusBadRequest)
		return
	}
	if len(out.reply) > 0 {
		s.writeMessage(w, out.reply, sse)
		return
	}
	if out.kind != protocol.KindRequest {
		if len(out.forward) > 0 {
			if err := s.writeUpstream(out.forward); err != nil {
				http.Error(w, "upstream write failed", http.StatusBadGateway)
				return
			}
		}
		s.writeAccepted(w)
		return
	}
	if len(out.forward) == 0 {
		http.Error(w, "request was not answered", http.StatusBadGateway)
		return
	}
	if s.cfg.UpstreamURL != "" && out.swap {
		body, err := credentials.PostSwapped(r.Context(), s.cfg.Vault, s.cfg.UpstreamURL, r.Header, out.forward, true)
		if err != nil {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
			return
		}
		s.writeMessage(w, body, sse)
		return
	}
	payload, status := s.roundTrip(r.Context(), out.idKey, out.forward)
	if status != 0 {
		http.Error(w, http.StatusText(status), status)
		return
	}
	s.writeMessage(w, payload, sse)
}

func (s *Stream) serveGET(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.SSE {
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "SSE is disabled", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowSession(w, r) {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming is unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	s.setSession(w)
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ch := make(chan []byte, 16)
	s.mu.Lock()
	s.subs = append(s.subs, ch)
	s.mu.Unlock()
	defer s.removeSub(ch)

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case msg, open := <-ch:
			if !open {
				return
			}
			writeSSE(w, msg)
			flusher.Flush()
		}
	}
}

func (s *Stream) serveDELETE(w http.ResponseWriter, r *http.Request) {
	if !s.allowSession(w, r) {
		return
	}
	s.endSession("client_close")
	w.WriteHeader(http.StatusOK)
}

func (s *Stream) allowSession(w http.ResponseWriter, r *http.Request) bool {
	s.mu.Lock()
	id := s.mcpID
	s.mu.Unlock()
	got := strings.TrimSpace(r.Header.Get(transport.HeaderSessionID))
	if id == "" {
		if got != "" {
			http.Error(w, "unknown session", http.StatusNotFound)
			return false
		}
		http.Error(w, "session is not initialized", http.StatusBadRequest)
		return false
	}
	if got == "" {
		http.Error(w, "Mcp-Session-Id header is required", http.StatusBadRequest)
		return false
	}
	if got != id {
		http.Error(w, "unknown session", http.StatusNotFound)
		return false
	}
	return true
}

func (s *Stream) roundTrip(ctx context.Context, idKey string, forward []byte) ([]byte, int) {
	ch := make(chan []byte, 1)
	s.mu.Lock()
	s.waiters[idKey] = ch
	s.mu.Unlock()
	if err := s.writeUpstream(forward); err != nil {
		s.mu.Lock()
		delete(s.waiters, idKey)
		s.mu.Unlock()
		return nil, http.StatusBadGateway
	}
	select {
	case payload, ok := <-ch:
		if !ok {
			return nil, http.StatusBadGateway
		}
		return payload, 0
	case <-ctx.Done():
		s.mu.Lock()
		if cur, ok := s.waiters[idKey]; ok && cur == ch {
			delete(s.waiters, idKey)
		}
		s.mu.Unlock()
		return nil, http.StatusGatewayTimeout
	}
}

func (s *Stream) writeUpstream(p []byte) error {
	s.upMu.Lock()
	defer s.upMu.Unlock()
	return transport.WriteFrame(s.upstreamOut, p)
}

func (s *Stream) deliver(payload []byte) {
	msg, err := protocol.Parse(payload)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil && msg.HasID {
		if ch, ok := s.waiters[msg.IDKey()]; ok {
			delete(s.waiters, msg.IDKey())
			ch <- append([]byte(nil), payload...)
			return
		}
	}
	cp := append([]byte(nil), payload...)
	for _, sub := range s.subs {
		select {
		case sub <- cp:
		default:
		}
	}
}

func (s *Stream) current() *Proxy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.proxy
}

func (s *Stream) endSession(reason string) {
	s.mu.Lock()
	p := s.proxy
	s.proxy = nil
	s.mcpID = ""
	for id, ch := range s.waiters {
		delete(s.waiters, id)
		close(ch)
	}
	subs := s.subs
	s.subs = nil
	for _, ch := range subs {
		close(ch)
	}
	s.mu.Unlock()
	if p != nil {
		_ = s.cfg.Store.EndSession(p.sessionID, reason, nil)
	}
}

func (s *Stream) removeSub(ch chan []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, sub := range s.subs {
		if sub == ch {
			s.subs = append(s.subs[:i], s.subs[i+1:]...)
			return
		}
	}
}

func (s *Stream) setSession(w http.ResponseWriter) {
	s.mu.Lock()
	id := s.mcpID
	s.mu.Unlock()
	if id != "" {
		w.Header().Set(transport.HeaderSessionID, id)
	}
}

func (s *Stream) writeMessage(w http.ResponseWriter, payload []byte, sse bool) {
	s.setSession(w)
	if sse {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		writeSSE(w, payload)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (s *Stream) writeAccepted(w http.ResponseWriter) {
	s.setSession(w)
	w.WriteHeader(http.StatusAccepted)
}

func writeSSE(w http.ResponseWriter, payload []byte) {
	fmt.Fprintf(w, "event: message\n")
	for _, line := range bytes.Split(payload, []byte("\n")) {
		fmt.Fprintf(w, "data: %s\n", line)
	}
	fmt.Fprintf(w, "\n")
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func acceptMode(r *http.Request) (sse bool, ok bool) {
	accept := r.Header.Get("Accept")
	if strings.TrimSpace(accept) == "" {
		return false, true
	}
	jsonOK := false
	sseOK := false
	for _, part := range strings.Split(accept, ",") {
		media := strings.TrimSpace(strings.Split(part, ";")[0])
		switch media {
		case "application/json", "*/*":
			jsonOK = true
		case "text/event-stream":
			sseOK = true
		}
	}
	if !jsonOK && !sseOK {
		return false, false
	}
	return sseOK && !jsonOK, true
}

func jsonContent(r *http.Request) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && media == "application/json"
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, transport.MaxFrame)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var max *http.MaxBytesError
		if errors.As(err, &max) {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return nil, err
		}
		http.Error(w, "read body", http.StatusBadRequest)
		return nil, err
	}
	return body, nil
}
