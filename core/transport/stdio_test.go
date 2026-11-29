package transport

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if err := WriteFrame(&buf, payload); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(&buf, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(&buf)
	got, err := ReadFrame(r)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("got %s err %v", got, err)
	}
	if _, err := ReadFrame(r); err != nil {
		t.Fatal(err)
	}
	_, err = ReadFrame(r)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("err %v", err)
	}
}

func TestRejectsEmbeddedNewline(t *testing.T) {
	err := WriteFrame(&bytes.Buffer{}, []byte("{\"a\":1}\n{\"b\":2}"))
	if err == nil {
		t.Fatal("expected newline rejection")
	}
}
