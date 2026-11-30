package phone

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSealOpenRoundtrip(t *testing.T) {
	a, _ := ecdh.P256().GenerateKey(rand.Reader)
	env, err := Seal(a.PublicKey().Bytes(), []byte(`{"v":1}`))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := Open(a, env)
	if err != nil || string(pt) != `{"v":1}` {
		t.Fatalf("open: %v %q", err, pt)
	}
	// Another key cannot open it; a flipped byte fails the tag.
	other, _ := ecdh.P256().GenerateKey(rand.Reader)
	if _, err := Open(other, env); err == nil {
		t.Fatal("wrong key opened the envelope")
	}
	ct, _ := b64.DecodeString(env.CT)
	ct[0] ^= 1
	env.CT = b64.EncodeToString(ct)
	if _, err := Open(a, env); err == nil {
		t.Fatal("tampered ciphertext opened")
	}
}

func TestDeviceIDAndFingerprint(t *testing.T) {
	s, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spub, _ := s.PublicKey.Bytes()
	id := DeviceID(spub)
	if len(id) != 16 || strings.ToLower(id) != id {
		t.Fatalf("device id %q", id)
	}
	fp := Fingerprint(spub, spub)
	if len(fp) != 9 || fp[4] != '-' || strings.ToUpper(fp) != fp {
		t.Fatalf("fingerprint %q", fp)
	}
}

type signer struct {
	priv *ecdsa.PrivateKey
	pub  []byte
}

func newSigner() signer {
	s, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := s.PublicKey.Bytes()
	return signer{s, pub}
}

func (s signer) decide(d Decision) Decision {
	d.V = 1
	if d.DeviceID == "" {
		d.DeviceID = DeviceID(s.pub)
	}
	d.Signature, _ = Sign(s.priv, d.Message())
	return d
}

func TestDecisionCheck(t *testing.T) {
	s := newSigner()
	now := time.Date(2026, 11, 29, 14, 5, 0, 0, time.UTC)
	exp := Expect{RequestID: "lease:abc", Nonce: "bm9uY2U=", Options: []string{"10m", "30m", "1h"},
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(10 * time.Minute), Now: now}
	good := Decision{RequestID: "lease:abc", Nonce: "bm9uY2U=", Decision: Approve, Choice: "30m", DecidedAt: FormatTime(now), Method: "biometry"}
	if err := s.decide(good).Check(s.pub, exp); err != nil {
		t.Fatalf("good decision refused: %v", err)
	}
	deny := good
	deny.Decision, deny.Choice = Deny, ""
	if err := s.decide(deny).Check(s.pub, exp); err != nil {
		t.Fatalf("deny refused: %v", err)
	}

	cases := map[string]func(d *Decision, e *Expect){
		"wrong nonce":      func(d *Decision, e *Expect) { d.Nonce = "b3RoZXI=" },
		"wrong request":    func(d *Decision, e *Expect) { d.RequestID = "lease:zzz" },
		"wrong choice":     func(d *Decision, e *Expect) { d.Choice = "4h" },
		"choice on no-opt": func(d *Decision, e *Expect) { e.Options = nil },
		"bad decision":     func(d *Decision, e *Expect) { d.Decision = "maybe" },
		"expired": func(d *Decision, e *Expect) {
			d.DecidedAt = FormatTime(now.Add(13 * time.Minute))
			e.Now = now.Add(13 * time.Minute)
		},
		"too early":       func(d *Decision, e *Expect) { d.DecidedAt = FormatTime(now.Add(-5 * time.Minute)) },
		"future":          func(d *Decision, e *Expect) { d.DecidedAt = FormatTime(now.Add(5 * time.Minute)) },
		"bad time":        func(d *Decision, e *Expect) { d.DecidedAt = "yesterday" },
		"wrong device id": func(d *Decision, e *Expect) { d.DeviceID = "0011223344556677" },
	}
	for name, mut := range cases {
		d, e := good, exp
		mut(&d, &e)
		if err := s.decide(d).Check(s.pub, e); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Signed, then a field changed after signing.
	tampered := s.decide(good)
	tampered.Choice = "1h"
	if err := tampered.Check(s.pub, exp); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("tampered choice: %v", err)
	}
	// Signed by another device's key, checked against ours.
	other := newSigner()
	forged := good
	forged.DeviceID = DeviceID(s.pub)
	forged = other.decide(forged)
	if err := forged.Check(s.pub, exp); err == nil {
		t.Error("another key's signature accepted")
	}
	if err := s.decide(good).Check(other.pub, exp); err == nil {
		t.Error("decision checked against the wrong device accepted")
	}
	// Garbage signature.
	g := s.decide(good)
	g.Signature = "AAAA"
	if err := g.Check(s.pub, exp); err == nil {
		t.Error("garbage signature accepted")
	}
	// No nonce expectation (approve-remote): any nonce the signature covers.
	e := exp
	e.Nonce = ""
	d := good
	d.Nonce = "c29tZXRoaW5n"
	if err := s.decide(d).Check(s.pub, e); err != nil {
		t.Errorf("nonce-less check: %v", err)
	}
}

func TestPairVerify(t *testing.T) {
	s := newSigner()
	a, _ := ecdh.P256().GenerateKey(rand.Reader)
	pairID, secret := NewPairing()
	r := PairResponse{DeviceID: DeviceID(s.pub), Name: "Cam's iPhone", SigningPub: b64.EncodeToString(s.pub),
		AgreementPub: b64.EncodeToString(a.PublicKey().Bytes()), InboxToken: "tok"}
	sign := func(r PairResponse, key []byte) PairResponse {
		msg := PairMessage(pairID, r)
		r.MAC = PairMAC(key, msg)
		r.Signature, _ = Sign(s.priv, msg)
		return r
	}
	k, err := sign(r, secret).Verify(pairID, secret)
	if err != nil {
		t.Fatal(err)
	}
	if k.Fingerprint != Fingerprint(s.pub, a.PublicKey().Bytes()) {
		t.Fatal("fingerprint")
	}
	if _, err := sign(r, []byte("other secret")).Verify(pairID, secret); err == nil {
		t.Error("wrong secret accepted")
	}
	if _, err := sign(r, secret).Verify("other-pair", secret); err == nil {
		t.Error("other pair id accepted")
	}
	bad := sign(r, secret)
	bad.Name = "Evil"
	if _, err := bad.Verify(pairID, secret); err == nil {
		t.Error("renamed after MAC accepted")
	}
	r2 := r
	r2.DeviceID = "0000000000000000"
	if _, err := sign(r2, secret).Verify(pairID, secret); err == nil {
		t.Error("underived device id accepted")
	}
	r3 := r
	r3.Name = "two\nlines"
	if _, err := sign(r3, secret).Verify(pairID, secret); err == nil {
		t.Error("newline name accepted")
	}
}

func TestPairLink(t *testing.T) {
	l := PairLink("https://r.example/a b", "00ff", []byte{0xfb, 0xff}, "cam main", []byte{0xff, 0xfe})
	want := "dopphone://pair?r=https%3A%2F%2Fr.example%2Fa%20b&p=00ff&k=-_8&n=cam%20main&a=__4"
	if l != want {
		t.Fatalf("link\n got %s\nwant %s", l, want)
	}
}

func TestSignedCard(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(m []byte) ([]byte, error) { return ed25519.Sign(priv, m), nil }
	cb, _ := Card{RequestID: "lease:1", Kind: KindLease, Nonce: "bm9uY2U="}.Marshal()
	pt, err := SignCard(cb, pub, sign)
	if err != nil {
		t.Fatal(err)
	}
	c, raw, err := OpenCard(pt, [][]byte{pub})
	if err != nil || c.RequestID != "lease:1" || string(raw) != string(cb) {
		t.Fatalf("open: %v %+v", err, c)
	}
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, err := OpenCard(pt, [][]byte{otherPub}); err == nil {
		t.Error("untrusted signer accepted")
	}
	// Signed by another key but claiming ours.
	var sc SignedCard
	_ = json.Unmarshal(pt, &sc)
	sc.Sig = b64.EncodeToString(ed25519.Sign(otherPriv, CardMessage(cb)))
	forged, _ := json.Marshal(sc)
	if _, _, err := OpenCard(forged, [][]byte{pub}); err == nil {
		t.Error("bad signature accepted")
	}
	// Card bytes changed after signing.
	_ = json.Unmarshal(pt, &sc)
	cb2, _ := Card{RequestID: "lease:2"}.Marshal()
	sc.Card = b64.EncodeToString(cb2)
	forged, _ = json.Marshal(sc)
	if _, _, err := OpenCard(forged, [][]byte{pub}); err == nil {
		t.Error("swapped card accepted")
	}
	// A bare (unsigned) card.
	if _, _, err := OpenCard(cb, [][]byte{pub}); err == nil {
		t.Error("unsigned card accepted")
	}
	// The daemon handing back a signature by another key is caught.
	if _, err := SignCard(cb, pub, func(m []byte) ([]byte, error) { return ed25519.Sign(otherPriv, m), nil }); err == nil {
		t.Error("SignCard kept a signature that does not match the key")
	}
}

func TestCardMarshalOptionsNeverNull(t *testing.T) {
	b, _ := Card{RequestID: "test:1", Kind: KindTest}.Marshal()
	if !strings.Contains(string(b), `"options":[]`) || !strings.Contains(string(b), `"v":1`) {
		t.Fatal(string(b))
	}
}

func TestRelayClient(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch {
		case r.URL.Path == "/v1/health":
			_, _ = w.Write([]byte(`{"ok":true,"apns":false,"version":"x"}`))
		case r.URL.Path == "/v1/devices/dev1/inbox" && r.Method == "POST":
			var in map[string]json.RawMessage
			_ = json.NewDecoder(r.Body).Decode(&in)
			if _, ok := in["envelope"]; !ok {
				w.WriteHeader(400)
				return
			}
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"item_id":"it1"}`))
		case r.URL.Path == "/v1/items/it1/decision":
			w.WriteHeader(204)
		case r.URL.Path == "/v1/items/gone/decision":
			w.WriteHeader(410)
			_, _ = w.Write([]byte(`{"error":"cancelled"}`))
		case r.URL.Path == "/v1/items/x/decision":
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"bad token"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := NewRelay(srv.URL + "/")
	ctx := context.Background()
	if h, err := c.Health(ctx); err != nil || !h.OK {
		t.Fatalf("health %v %v", h, err)
	}
	id, err := c.PostInbox(ctx, "dev1", "tok", "2026-11-29T14:18:00Z", Envelope{V: 1})
	if err != nil || id != "it1" || gotAuth != "Bearer tok" {
		t.Fatalf("post %q %v %q", id, err, gotAuth)
	}
	if d, err := c.GetDecision(ctx, "it1", "tok"); d != nil || err != nil {
		t.Fatalf("pending decision %v %v", d, err)
	}
	if _, err := c.GetDecision(ctx, "gone", "tok"); !errors.Is(err, ErrGone) {
		t.Fatalf("gone: %v", err)
	}
	var ae *APIError
	if _, err := c.GetDecision(ctx, "x", "tok"); !errors.As(err, &ae) || ae.Status != 401 || ae.Message != "bad token" {
		t.Fatalf("api error: %v", err)
	}
}
