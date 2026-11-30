package phonetest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/fray/dop/internal/phone"
)

// The phone lists only cards a trusted admin signed (PROTOCOL §3.1):
// a forged card — another key, a bad signature, no signature — is
// dropped, even though the relay accepted it with the inbox token.
func TestPhoneDropsForgedCards(t *testing.T) {
	srv := httptest.NewServer(NewRelay())
	defer srv.Close()
	c := Client{Base: srv.URL}
	p := NewPhone("cam")
	if err := c.Register(p); err != nil {
		t.Fatal(err)
	}
	adminPub, adminPriv, _ := ed25519.GenerateKey(rand.Reader)
	p.Trusted = [][]byte{adminPub}
	_, evilPriv, _ := ed25519.GenerateKey(rand.Reader)
	evilPub := evilPriv.Public().(ed25519.PublicKey)
	relay := phone.NewRelay(srv.URL)

	post := func(plaintext []byte) {
		t.Helper()
		env, err := phone.Seal(p.AgreementPub(), plaintext)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := relay.PostInbox(context.Background(), p.DeviceID(), p.InboxToken, "2099-01-01T00:00:00Z", env); err != nil {
			t.Fatal(err)
		}
	}
	signWith := func(priv ed25519.PrivateKey) func([]byte) ([]byte, error) {
		return func(m []byte) ([]byte, error) { return ed25519.Sign(priv, m), nil }
	}
	card := func(id string) []byte {
		b, _ := phone.Card{RequestID: id, Kind: phone.KindTest, Nonce: phone.NewNonce()}.Marshal()
		return b
	}

	good, _ := phone.SignCard(card("test:good"), adminPub, signWith(adminPriv))
	post(good)
	wrongKey, _ := phone.SignCard(card("test:wrong-key"), evilPub, signWith(evilPriv))
	post(wrongKey)
	// Claims the trusted key, signed by another.
	var sc phone.SignedCard
	_ = json.Unmarshal(good, &sc)
	cb := card("lease:real-request")
	sc.Card = base64.StdEncoding.EncodeToString(cb)
	sc.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(evilPriv, phone.CardMessage(cb)))
	badSig, _ := json.Marshal(sc)
	post(badSig)
	post(card("test:unsigned")) // a bare card, no wrapper
	missing, _ := json.Marshal(phone.SignedCard{Card: base64.StdEncoding.EncodeToString(card("test:no-sig")), AdminPub: base64.StdEncoding.EncodeToString(adminPub)})
	post(missing)

	items, cards, err := c.Inbox(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || len(cards) != 1 || cards[0].RequestID != "test:good" {
		t.Fatalf("listed %+v", cards)
	}
	if p.Dropped != 4 {
		t.Fatalf("dropped %d, want 4", p.Dropped)
	}
	// A phone paired with nobody trusts nothing.
	q := &Phone{Agreement: p.Agreement, Signing: p.Signing, DeviceToken: p.DeviceToken}
	if _, cards, _ := c.Inbox(q); len(cards) != 0 {
		t.Fatal("untrusting phone listed a card")
	}
}

func TestParseLinkNeedsAdminKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	id, secret := phone.NewPairing()
	l, err := ParseLink(phone.PairLink("https://r.example/x y", id, secret, "cam main", pub))
	if err != nil || l.Relay != "https://r.example/x y" || l.VaultLabel != "cam main" || string(l.AdminPub) != string(pub) || l.PairID != id {
		t.Fatalf("%+v %v", l, err)
	}
	if _, err := ParseLink("dopphone://pair?r=x&p=1&k=AAAA&n=y"); err == nil {
		t.Fatal("link without a= accepted")
	}
}
