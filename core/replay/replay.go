// Package replay plays a recorded session back one client request at a time.
// It does not call the upstream server. The live JSON-RPC id is written into
// the stored response.
package replay

import (
	"fmt"
	"io"

	"github.com/nileshmishra/flightgate/core/protocol"
	"github.com/nileshmishra/flightgate/core/trace"
)

// Player walks events in seq order.
type Player struct {
	events []trace.Event
	i      int
}

// Len is the number of stored events.
func (p *Player) Len() int { return len(p.events) }

// Load reads a session into a player.
func Load(st *trace.Store, sessionID string) (*Player, error) {
	events, err := st.Events(sessionID)
	if err != nil {
		return nil, err
	}
	return &Player{events: events}, nil
}

// Playback returns the recorded response. upstream is not called. Replay
// never dispatches a live tool.
func (p *Player) Playback(live []byte, upstream func([]byte) ([]byte, error)) ([]byte, error) {
	_ = upstream
	return p.ResponseFor(live)
}

// ResponseFor returns the recorded response for the next client request.
// The request must match the stored fingerprint. The returned frame uses the
// id from live.
func (p *Player) ResponseFor(live []byte) ([]byte, error) {
	msg, err := protocol.Parse(live)
	if err != nil {
		return nil, err
	}
	if msg.Kind() != protocol.KindRequest {
		return nil, fmt.Errorf("playback expects a request")
	}
	fp, err := msg.Fingerprint()
	if err != nil {
		return nil, err
	}
	for p.i < len(p.events) {
		ev := p.events[p.i]
		if ev.Direction == "c2s" && ev.Kind == string(protocol.KindRequest) {
			break
		}
		p.i++
	}
	if p.i >= len(p.events) {
		return nil, io.EOF
	}
	req := p.events[p.i]
	if req.Fingerprint != "" && req.Fingerprint != fp {
		return nil, fmt.Errorf("replay diverged at seq %d", req.Seq)
	}
	p.i++
	for j := p.i; j < len(p.events); j++ {
		ev := p.events[j]
		if ev.ExchangeID != req.ExchangeID || ev.ExchangeID == "" {
			continue
		}
		if ev.Direction == "c2s" {
			continue
		}
		if ev.Kind != string(protocol.KindResponse) && ev.Kind != string(protocol.KindError) {
			continue
		}
		p.i = j + 1
		return protocol.RewriteID(ev.Payload, msg.IDRaw)
	}
	return nil, fmt.Errorf("no recorded response for seq %d", req.Seq)
}
