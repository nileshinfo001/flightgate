package transport

import "testing"

func TestOriginAllowed(t *testing.T) {
	ok := []string{
		"",
		"http://127.0.0.1",
		"http://127.0.0.1:8080",
		"https://localhost",
		"http://localhost:3000",
		"http://[::1]:8080",
	}
	for _, origin := range ok {
		if !OriginAllowed(origin) {
			t.Errorf("allowed origin rejected: %q", origin)
		}
	}
	bad := []string{
		"null",
		"http://evil.example",
		"http://127.0.0.1.evil.example",
		"http://localhost.evil.example",
		"file://localhost/tmp",
		"http://8.8.8.8",
	}
	for _, origin := range bad {
		if OriginAllowed(origin) {
			t.Errorf("origin should be forbidden: %q", origin)
		}
	}
}

func TestNormalizeListen(t *testing.T) {
	got, err := NormalizeListen("")
	if err != nil || got != "127.0.0.1:8080" {
		t.Fatalf("default %q err %v", got, err)
	}
	got, err = NormalizeListen(":9090")
	if err != nil || got != "127.0.0.1:9090" {
		t.Fatalf("empty host %q err %v", got, err)
	}
	got, err = NormalizeListen("localhost:9090")
	if err != nil || got != "127.0.0.1:9090" {
		t.Fatalf("localhost %q err %v", got, err)
	}
	got, err = NormalizeListen("[::1]:9090")
	if err != nil || got != "[::1]:9090" {
		t.Fatalf("ipv6 %q err %v", got, err)
	}
	if _, err := NormalizeListen("0.0.0.0:8080"); err == nil {
		t.Fatal("public bind was accepted")
	}
}
