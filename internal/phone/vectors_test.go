package phone

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Vectors (PROTOCOL §8). Keys are fixed scalars = SHA-256 of a label.
// Regenerate with:
//
//	DOP_PHONE_WRITE_VECTORS=../../testdata/phone,$HOME/Repos/dop-ios/docs/vectors go test ./internal/phone -run TestVectors
//
// Signatures are randomized ECDSA, so a regeneration changes them; the
// test checks the stored ones verify and that everything else is
// recomputed byte-for-byte.

const vectorDir = "../../testdata/phone"

func scalar(label string) []byte { h := sha256.Sum256([]byte(label)); return h[:] }

func vecKeys(t *testing.T) (recipient, eph *ecdh.PrivateKey, signing *ecdsa.PrivateKey, agreement *ecdh.PrivateKey) {
	t.Helper()
	var err error
	if recipient, err = ecdh.P256().NewPrivateKey(scalar("dop-phone vector: recipient A")); err != nil {
		t.Fatal(err)
	}
	if eph, err = ecdh.P256().NewPrivateKey(scalar("dop-phone vector: ephemeral E")); err != nil {
		t.Fatal(err)
	}
	if signing, err = ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar("dop-phone vector: signing S")); err != nil {
		t.Fatal(err)
	}
	if agreement, err = ecdh.P256().NewPrivateKey(scalar("dop-phone vector: agreement A")); err != nil {
		t.Fatal(err)
	}
	return
}

type sealVector struct {
	Comment       string   `json:"comment"`
	RecipientPriv string   `json:"recipient_priv"`
	RecipientPub  string   `json:"recipient_pub"`
	EphemeralPriv string   `json:"ephemeral_priv"`
	EphemeralPub  string   `json:"ephemeral_pub"`
	Shared        string   `json:"shared"`
	Salt          string   `json:"salt"`
	Info          string   `json:"info"`
	Key           string   `json:"key"`
	AAD           string   `json:"aad"`
	Nonce         string   `json:"nonce"`
	Plaintext     string   `json:"plaintext"`
	Card          Card     `json:"card"`
	Envelope      Envelope `json:"envelope"`
}

type cardVector struct {
	Comment   string `json:"comment"`
	AdminSeed string `json:"admin_seed"`
	AdminPub  string `json:"admin_pub"`
	CardBytes string `json:"card_bytes"`
	Card      Card   `json:"card"`
	Message   string `json:"message"`
	Sig       string `json:"sig"`
	Signed    string `json:"signed"`
}

func vecAdmin() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(scalar("dop-phone vector: admin ed25519"))
}

func buildCard(t *testing.T) cardVector {
	priv := vecAdmin()
	pub := priv.Public().(ed25519.PublicKey)
	card := vecCard()
	cb, err := card.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignCard(cb, pub, func(m []byte) ([]byte, error) { return ed25519.Sign(priv, m), nil })
	if err != nil {
		t.Fatal(err)
	}
	return cardVector{
		Comment:   "PROTOCOL §3.1. admin_seed is the 32-byte ed25519 seed (CryptoKit Curve25519.Signing.PrivateKey(rawRepresentation:)). message = \"dop-phone-card-v1\\n\" ‖ card_bytes; sig = ed25519(message). signed is the exact sealed plaintext {card, admin_pub, sig}.",
		AdminSeed: b64.EncodeToString(priv.Seed()), AdminPub: b64.EncodeToString(pub), CardBytes: string(cb), Card: card,
		Message: string(CardMessage(cb)), Sig: b64.EncodeToString(ed25519.Sign(priv, CardMessage(cb))), Signed: string(signed),
	}
}

type decisionVector struct {
	Comment     string   `json:"comment"`
	SigningPriv string   `json:"signing_priv,omitempty"`
	SigningPub  string   `json:"signing_pub"`
	DeviceID    string   `json:"device_id"`
	Message     string   `json:"message"`
	MessageHash string   `json:"message_sha256"`
	Decision    Decision `json:"decision"`
}

type pairVector struct {
	Comment       string       `json:"comment"`
	PairID        string       `json:"pair_id"`
	PairSecret    string       `json:"pair_secret"`
	PairSecretURL string       `json:"pair_secret_b64url"`
	Relay         string       `json:"relay"`
	VaultLabel    string       `json:"vault_label"`
	Link          string       `json:"link"`
	SigningPriv   string       `json:"signing_priv"`
	AgreementPriv string       `json:"agreement_priv"`
	Fingerprint   string       `json:"fingerprint"`
	Message       string       `json:"message"`
	MAC           string       `json:"mac"`
	Response      PairResponse `json:"response"`
}

func vecCard() Card {
	return Card{V: 1, RequestID: "lease:3f9c2a1b", Kind: KindLease, Title: "Lease request", Subject: "notion-sync",
		Who: "Outgrey-VPS-Operator (signed by its agent key)", Where: "outgrey-vps", Touches: "notion-ro, boiler-rw",
		Effect:  "Outgrey-VPS-Operator gets a short-lived bearer with the grants of notion-sync.",
		Options: []string{"10m", "30m", "1h"}, Default: "10m", Risk: RiskRoutine,
		Nonce: b64.EncodeToString(scalar("dop-phone vector: card nonce")[:16]), IssuedAt: "2026-11-29T14:03:00Z",
		ExpiresAt: "2026-11-29T14:18:00Z", Vault: "camille-main"}
}

func buildSeal(t *testing.T) sealVector {
	recipient, eph, _, _ := vecKeys(t)
	nonce := scalar("dop-phone vector: gcm nonce")[:12]
	card := vecCard()
	pt := []byte(buildCard(t).Signed)
	env, err := SealWith(recipient.PublicKey().Bytes(), pt, eph, nonce)
	if err != nil {
		t.Fatal(err)
	}
	shared, _ := eph.ECDH(recipient.PublicKey())
	salt := append(append([]byte{}, eph.PublicKey().Bytes()...), recipient.PublicKey().Bytes()...)
	key, _ := sealKey(shared, eph.PublicKey().Bytes(), recipient.PublicKey().Bytes())
	return sealVector{
		Comment:       "PROTOCOL §3. Private keys are raw 32-byte scalars (CryptoKit rawRepresentation). salt = ephemeral_pub ‖ recipient_pub. plaintext is the exact sealed bytes: the signed-card wrapper {card, admin_pub, sig} from card.json (card is that card, parsed, for reading); envelope.ct = AES-256-GCM ciphertext ‖ tag.",
		RecipientPriv: b64.EncodeToString(recipient.Bytes()), RecipientPub: b64.EncodeToString(recipient.PublicKey().Bytes()),
		EphemeralPriv: b64.EncodeToString(eph.Bytes()), EphemeralPub: b64.EncodeToString(eph.PublicKey().Bytes()),
		Shared: b64.EncodeToString(shared), Salt: b64.EncodeToString(salt), Info: SealInfo, Key: b64.EncodeToString(key),
		AAD: SealInfo, Nonce: b64.EncodeToString(nonce), Plaintext: string(pt), Card: card, Envelope: env,
	}
}

func vecDecisionFields(t *testing.T) Decision {
	_, _, signing, _ := vecKeys(t)
	spub, _ := signing.PublicKey.Bytes()
	c := vecCard()
	return Decision{V: 1, RequestID: c.RequestID, Nonce: c.Nonce, Decision: Approve, Choice: "30m",
		DeviceID: DeviceID(spub), DecidedAt: "2026-11-29T14:05:12Z", Method: "biometry"}
}

func vecPair(t *testing.T) (pairVector, []byte) {
	_, _, signing, agreement := vecKeys(t)
	spub, _ := signing.PublicKey.Bytes()
	secret := scalar("dop-phone vector: pair secret")
	pairID := hex.EncodeToString(scalar("dop-phone vector: pair id")[:16])
	r := PairResponse{DeviceID: DeviceID(spub), Name: "Camille's iPhone", SigningPub: b64.EncodeToString(spub),
		AgreementPub: b64.EncodeToString(agreement.PublicKey().Bytes()), InboxToken: base64.RawURLEncoding.EncodeToString(scalar("dop-phone vector: inbox token"))}
	msg := PairMessage(pairID, r)
	r.MAC = PairMAC(secret, msg)
	sb, _ := signing.Bytes()
	return pairVector{
		Comment: "PROTOCOL §5. message = the seven lines joined with \\n; mac = HMAC-SHA256(pair_secret raw bytes, message); response.signature = ECDSA P-256 SHA-256 DER over message by the signing key.",
		PairID:  pairID, PairSecret: b64.EncodeToString(secret), PairSecretURL: base64.RawURLEncoding.EncodeToString(secret),
		Relay: "https://relay.example.test/dop", VaultLabel: "camille main", Link: PairLink("https://relay.example.test/dop", pairID, secret, "camille main", vecAdmin().Public().(ed25519.PublicKey)),
		SigningPriv: b64.EncodeToString(sb), AgreementPriv: b64.EncodeToString(agreement.Bytes()),
		Fingerprint: Fingerprint(spub, agreement.PublicKey().Bytes()), Message: string(msg), MAC: r.MAC, Response: r,
	}, secret
}

func writeVector(t *testing.T, name string, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep '&' in the link readable
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	for _, dir := range strings.Split(os.Getenv("DOP_PHONE_WRITE_VECTORS"), ",") {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func readVector(t *testing.T, name string, v any) {
	b, err := os.ReadFile(filepath.Join(vectorDir, name))
	if err != nil {
		t.Fatalf("%s: %v (regenerate: see vectors_test.go)", name, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func TestVectors(t *testing.T) {
	_, _, signing, _ := vecKeys(t)
	spub, _ := signing.PublicKey.Bytes()
	if os.Getenv("DOP_PHONE_WRITE_VECTORS") != "" {
		writeVector(t, "card.json", buildCard(t))
		writeVector(t, "seal.json", buildSeal(t))
		d := vecDecisionFields(t)
		d.Signature, _ = Sign(signing, d.Message())
		sb, _ := signing.Bytes()
		h := sha256.Sum256(d.Message())
		writeVector(t, "decision.json", decisionVector{
			Comment:     "PROTOCOL §4. message = the seven lines joined with \\n (no trailing newline); decision.signature = ECDSA P-256 SHA-256 DER, b64. message_sha256 is hex, for debugging.",
			SigningPriv: b64.EncodeToString(sb), SigningPub: b64.EncodeToString(spub), DeviceID: d.DeviceID,
			Message: string(d.Message()), MessageHash: hex.EncodeToString(h[:]), Decision: d})
		pv, _ := vecPair(t)
		pv.Response.Signature, _ = Sign(signing, []byte(pv.Message))
		writeVector(t, "pair.json", pv)
	}

	t.Run("card", func(t *testing.T) {
		var got cardVector
		readVector(t, "card.json", &got)
		want := buildCard(t)
		wb, _ := json.Marshal(want)
		gb, _ := json.Marshal(got)
		if !bytes.Equal(wb, gb) {
			t.Fatalf("card vector drifted:\nfile %s\nwant %s", gb, wb)
		}
		pub, _ := b64.DecodeString(got.AdminPub)
		if _, raw, err := OpenCard([]byte(got.Signed), [][]byte{pub}); err != nil || string(raw) != got.CardBytes {
			t.Fatalf("open card: %v", err)
		}
	})
	t.Run("seal", func(t *testing.T) {
		var got sealVector
		readVector(t, "seal.json", &got)
		want := buildSeal(t)
		wb, _ := json.Marshal(want)
		gb, _ := json.Marshal(got)
		if !bytes.Equal(wb, gb) {
			t.Fatalf("seal vector drifted:\nfile %s\nwant %s", gb, wb)
		}
		recipient, _, _, _ := vecKeys(t)
		pt, err := Open(recipient, got.Envelope)
		if err != nil || string(pt) != got.Plaintext {
			t.Fatalf("open: %v %q", err, pt)
		}
	})
	t.Run("decision", func(t *testing.T) {
		var got decisionVector
		readVector(t, "decision.json", &got)
		want := vecDecisionFields(t)
		want.Signature = got.Decision.Signature
		if got.Decision != want || got.Message != string(want.Message()) || got.SigningPub != b64.EncodeToString(spub) {
			t.Fatalf("decision vector drifted: %+v", got)
		}
		c := vecCard()
		issued, _ := ParseTime(c.IssuedAt)
		exp, _ := ParseTime(c.ExpiresAt)
		if err := got.Decision.Check(spub, Expect{RequestID: c.RequestID, Nonce: c.Nonce, Options: c.Options, IssuedAt: issued, ExpiresAt: exp, Now: exp}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("pair", func(t *testing.T) {
		var got pairVector
		readVector(t, "pair.json", &got)
		want, secret := vecPair(t)
		want.Response.Signature = got.Response.Signature
		wb, _ := json.Marshal(want)
		gb, _ := json.Marshal(got)
		if !bytes.Equal(wb, gb) {
			t.Fatalf("pair vector drifted:\nfile %s\nwant %s", gb, wb)
		}
		if _, err := got.Response.Verify(got.PairID, secret); err != nil {
			t.Fatal(err)
		}
	})
}

// The Swift app writes decision-swift.json (same layout as
// decision.json, signing_priv omitted; Secure Enclave / simulator key).
func TestSwiftDecisionVector(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(vectorDir, "decision-swift.json"))
	if os.IsNotExist(err) {
		t.Skip("testdata/phone/decision-swift.json not produced yet")
	}
	if err != nil {
		t.Fatal(err)
	}
	var v decisionVector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	spub, err := ParsePub(v.SigningPub)
	if err != nil {
		t.Fatal(err)
	}
	if v.Message != "" && v.Message != string(v.Decision.Message()) {
		t.Fatalf("message differs from the canonical form:\nswift %q\ngo    %q", v.Message, v.Decision.Message())
	}
	if v.DeviceID != "" && v.DeviceID != DeviceID(spub) {
		t.Fatalf("device_id %s, want %s", v.DeviceID, DeviceID(spub))
	}
	at, _ := ParseTime(v.Decision.DecidedAt)
	if err := v.Decision.Check(spub, Expect{RequestID: v.Decision.RequestID, Nonce: v.Decision.Nonce,
		Options: optionsFor(v.Decision), IssuedAt: at, ExpiresAt: at, Now: at}); err != nil {
		t.Fatal(err)
	}
}

func optionsFor(d Decision) []string {
	if d.Choice == "" {
		return nil
	}
	return []string{d.Choice}
}

var _ = time.Second
