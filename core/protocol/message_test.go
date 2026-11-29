package protocol

import (
	"encoding/json"
	"testing"
)

func TestParseToolCallAndFingerprintStable(t *testing.T) {
	a, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell","arguments":{"command":"pwd","z":1,"a":"x"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind() != KindRequest || a.IDType != "number" || a.IDKey() != "1" {
		t.Fatalf("kind=%s idType=%s id=%s", a.Kind(), a.IDType, a.IDKey())
	}
	name, args := a.Tool()
	if name != "shell" || args["command"] != "pwd" {
		t.Fatalf("tool=%s args=%v", name, args)
	}
	b, err := Parse([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"arguments":{"a":"x","z":1,"command":"pwd"},"name":"shell"}}`))
	if err != nil {
		t.Fatal(err)
	}
	fa, err := a.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	fb, err := b.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if fa == "" || fa != fb {
		t.Fatalf("fingerprints differ: %s vs %s", fa, fb)
	}
	strID, err := Parse([]byte(`{"jsonrpc":"2.0","id":"1","method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	if strID.IDKey() == a.IDKey() {
		t.Fatal("string id and number id collided")
	}
}

func TestCanonicalNestedKeyOrder(t *testing.T) {
	got, err := Canonical(map[string]any{
		"b": map[string]any{"d": json.Number("2"), "c": "x"},
		"a": []any{"z", json.Number("1")},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":["z",1],"b":{"c":"x","d":2}}`
	if string(got) != want {
		t.Fatalf("got %s", got)
	}
}

func TestRewriteID(t *testing.T) {
	out, err := RewriteID([]byte(`{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`), []byte(`"abc"`))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if msg.IDType != "string" || msg.IDKey() != `"abc"` {
		t.Fatalf("id type=%s key=%s body=%s", msg.IDType, msg.IDKey(), out)
	}
}
