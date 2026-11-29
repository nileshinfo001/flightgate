// Package protocol is the JSON-RPC framing FlightGate shares across the proxy,
// the trace store, and replay. It has no dependency on policy or storage.
package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

const (
	// CodeDeny is returned when a policy rule blocks a call.
	CodeDeny = -32001
	// CodeApproval is returned when a local approval is refused or times out.
	CodeApproval = -32002
	// CodePolicyFault is returned when a message cannot be evaluated safely.
	CodePolicyFault = -32003
)

// Kind is the role of one JSON-RPC frame.
type Kind string

const (
	KindRequest      Kind = "request"
	KindResponse     Kind = "response"
	KindNotification Kind = "notification"
	KindError        Kind = "error"
)

// Message is one parsed JSON-RPC object. Value keeps json.Number for ids and
// numeric params so a later marshal does not turn 1 into 1.0.
type Message struct {
	Value  map[string]any
	Method string
	HasID  bool
	IDRaw  json.RawMessage
	IDType string
}

// Parse decodes a single JSON object. Trailing data is rejected.
func Parse(b []byte) (Message, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(b)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return Message{}, fmt.Errorf("parse json-rpc: %w", err)
	}
	if dec.More() {
		return Message{}, fmt.Errorf("parse json-rpc: trailing data")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return Message{}, fmt.Errorf("parse json-rpc: expected an object")
	}
	ver, _ := m["jsonrpc"].(string)
	if ver != "2.0" {
		return Message{}, fmt.Errorf("parse json-rpc: jsonrpc must be \"2.0\"")
	}
	msg := Message{Value: m}
	if method, ok := m["method"].(string); ok {
		msg.Method = method
	}
	if id, ok := m["id"]; ok {
		switch id.(type) {
		case nil, string, json.Number:
		default:
			return Message{}, fmt.Errorf("parse json-rpc: id must be a string, number, or null")
		}
		raw, err := Marshal(id)
		if err != nil {
			return Message{}, err
		}
		msg.HasID = true
		msg.IDRaw = raw
		msg.IDType = idType(id)
	}
	return msg, nil
}

func idType(id any) string {
	switch id.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case json.Number:
		return "number"
	default:
		return ""
	}
}

// Kind classifies the frame. A JSON-RPC error object is a response whose
// Kind is KindError so traces can filter failures without a second pass.
func (m Message) Kind() Kind {
	_, hasResult := m.Value["result"]
	_, hasError := m.Value["error"]
	switch {
	case m.Method != "" && !m.HasID:
		return KindNotification
	case m.Method != "" && m.HasID:
		return KindRequest
	case m.HasID && hasError:
		return KindError
	case m.HasID && hasResult:
		return KindResponse
	default:
		return KindError
	}
}

// IDKey is the map key for an in-flight call. The raw JSON is preserved so
// numeric 1 and string "1" do not collide.
func (m Message) IDKey() string {
	if !m.HasID {
		return ""
	}
	return string(m.IDRaw)
}

// ParamsMap returns params when it is an object.
func (m Message) ParamsMap() map[string]any {
	p, _ := m.Value["params"].(map[string]any)
	return p
}

// Tool returns the tools/call name and arguments object.
func (m Message) Tool() (string, map[string]any) {
	if m.Method != "tools/call" {
		return "", nil
	}
	params := m.ParamsMap()
	name, _ := params["name"].(string)
	args, _ := params["arguments"].(map[string]any)
	if args == nil {
		args = map[string]any{}
	}
	return name, args
}

// URI returns a resource URI from params.uri when present.
func (m Message) URI() string {
	params := m.ParamsMap()
	u, _ := params["uri"].(string)
	return u
}

// ProgressToken reads params.progressToken or params._meta.progressToken.
func (m Message) ProgressToken() string {
	params := m.ParamsMap()
	if params == nil {
		return ""
	}
	if t, ok := scalarString(params["progressToken"]); ok {
		return t
	}
	meta, _ := params["_meta"].(map[string]any)
	if meta == nil {
		return ""
	}
	t, _ := scalarString(meta["progressToken"])
	return t
}

func scalarString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, t != ""
	case json.Number:
		return t.String(), true
	default:
		return "", false
	}
}

// Failure reports a JSON-RPC error or a tool result with isError set.
func (m Message) Failure() (bool, *int, string) {
	if errObj, ok := m.Value["error"].(map[string]any); ok {
		var codep *int
		if n, ok := errObj["code"].(json.Number); ok {
			if i, err := n.Int64(); err == nil {
				c := int(i)
				codep = &c
			}
		}
		text, _ := errObj["message"].(string)
		return true, codep, text
	}
	result, _ := m.Value["result"].(map[string]any)
	if result == nil {
		return false, nil, ""
	}
	if isErr, _ := result["isError"].(bool); isErr {
		return true, nil, "tool error"
	}
	return false, nil, ""
}

// Fingerprint hashes canonical method + params. Playback matches on this,
// not on the JSON-RPC id, because a new run uses new ids.
func (m Message) Fingerprint() (string, error) {
	body, err := Canonical(map[string]any{
		"method": m.Method,
		"params": m.Value["params"],
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

// Document is the object policy paths address. arguments and uri sit at the
// top so rules can say $.arguments.token, while params keeps the raw object.
func (m Message) Document(tool, uri string, args map[string]any) map[string]any {
	doc := map[string]any{
		"method": m.Method,
		"tool":   tool,
		"uri":    uri,
	}
	if args != nil {
		doc["arguments"] = args
	}
	if p := m.ParamsMap(); p != nil {
		doc["params"] = p
	}
	if r, ok := m.Value["result"]; ok {
		doc["result"] = r
	}
	if e, ok := m.Value["error"]; ok {
		doc["error"] = e
	}
	return doc
}

// Marshal encodes compact JSON without HTML escaping.
func Marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Clone deep-copies a JSON value through encoding/json, preserving numbers.
func Clone(v any) (any, error) {
	b, err := Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// ErrorFrame builds a JSON-RPC error response. idRaw is the request id.
func ErrorFrame(idRaw json.RawMessage, code int, message, action, ruleID, reason string) ([]byte, error) {
	frame := map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    code,
			"message": message,
			"data": map[string]any{
				"flightgate": map[string]any{
					"action":  action,
					"rule_id": ruleID,
					"reason":  reason,
				},
			},
		},
	}
	if len(idRaw) == 0 {
		frame["id"] = nil
	} else {
		dec := json.NewDecoder(bytes.NewReader(idRaw))
		dec.UseNumber()
		var idv any
		if err := dec.Decode(&idv); err != nil {
			return nil, err
		}
		frame["id"] = idv
	}
	return Marshal(frame)
}

// RewriteID returns payload with its JSON-RPC id replaced by idRaw.
func RewriteID(payload, idRaw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if len(idRaw) == 0 {
		delete(m, "id")
	} else {
		idDec := json.NewDecoder(bytes.NewReader(idRaw))
		idDec.UseNumber()
		var idv any
		if err := idDec.Decode(&idv); err != nil {
			return nil, err
		}
		m["id"] = idv
	}
	return Marshal(m)
}
