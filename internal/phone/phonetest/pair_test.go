package phonetest

import (
	"bytes"
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fray/dop/internal/phone"
)

// The Mac's side of pairing (phone.PairSession, shared by `dop phone
// pair` and the TUI) against the fake relay and a software phone.
func TestPairSessionWaitVerifyConfirm(t *testing.T) {
	srv := httptest.NewServer(NewRelay())
	defer srv.Close()
	ctx := context.Background()
	adminPub := bytes.Repeat([]byte{9}, 32)
	s, err := phone.StartPairing(ctx, srv.URL+"/", "test-mac", adminPub)
	if err != nil {
		t.Fatal(err)
	}
	if s.RelayURL != srv.URL {
		t.Fatalf("relay URL not trimmed: %q", s.RelayURL)
	}
	if r, err := s.Poll(ctx); r != nil || err != nil {
		t.Fatalf("a fresh slot is waiting: %v %v", r, err)
	}
	l, err := ParseLink(s.Link)
	if err != nil || l.PairID != s.ID || !bytes.Equal(l.Secret, s.Secret) || l.VaultLabel != "test-mac" {
		t.Fatalf("link %+v: %v", l, err)
	}
	p := NewPhone("Cam's iPhone")
	state := make(chan string, 1)
	go func() {
		st, err := Client{Base: srv.URL}.Pair(p, s.Link, 5*time.Second)
		if err != nil {
			st = err.Error()
		}
		state <- st
	}()
	resp, err := s.Wait(ctx, time.Now().Add(5*time.Second), 10*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := s.Verify(resp)
	if err != nil || keys.Fingerprint != p.Fingerprint() || resp.DeviceID != p.DeviceID() {
		t.Fatalf("verify: %v (fp %s want %s)", err, keys.Fingerprint, p.Fingerprint())
	}
	if got := phone.Label(resp, ""); got != "Cam's iPhone" {
		t.Fatalf("label %q", got)
	}
	if got := phone.Label(resp, "work phone"); got != "work phone" {
		t.Fatalf("override label %q", got)
	}
	// A response for another slot does not verify.
	other := phone.StoreRequest{PairID: "00", Secret: s.Secret, Response: *resp}
	if _, err := other.Response.Verify(other.PairID, other.Secret); err == nil {
		t.Fatal("a response verified against the wrong pair id")
	}
	if err := s.Confirm(ctx, true); err != nil {
		t.Fatal(err)
	}
	if st := <-state; st != "confirmed" {
		t.Fatalf("phone saw %q", st)
	}
	if _, err := s.Poll(ctx); !phone.Final(err) {
		t.Fatalf("a confirmed slot is final: %v", err)
	}
}

func TestPairSessionTimeoutAndExpired(t *testing.T) {
	srv := httptest.NewServer(NewRelay())
	defer srv.Close()
	ctx := context.Background()
	s, err := phone.StartPairing(ctx, srv.URL, "test-mac", bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Wait(ctx, time.Now().Add(30*time.Millisecond), 10*time.Millisecond, nil); err != phone.ErrPairTimeout {
		t.Fatalf("want timeout, got %v", err)
	}
	s.ID = "ffffffffffffffffffffffffffffffff" // no such slot: the relay 404s
	if _, err := s.Poll(ctx); err != phone.ErrPairExpired || !phone.Final(err) {
		t.Fatalf("want expired, got %v", err)
	}
}

func TestRelayURLPrecedence(t *testing.T) {
	t.Setenv("DOP_PHONE_RELAY", "")
	if got := phone.RelayURL("", "https://pref/"); got != "https://pref" {
		t.Fatalf("pref: %q", got)
	}
	t.Setenv("DOP_PHONE_RELAY", "https://env/")
	if got := phone.RelayURL("", "https://pref"); got != "https://env" {
		t.Fatalf("env over pref: %q", got)
	}
	if got := phone.RelayURL("https://flag/", "https://pref"); got != "https://flag" {
		t.Fatalf("flag first: %q", got)
	}
}
