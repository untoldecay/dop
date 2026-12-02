// Package phone is the Mac side of the phone approver (dop-cd4.1). The
// wire contract is dop-ios docs/PROTOCOL.md v1: P-256 ECIES sealed
// request cards (Mac → phone), ECDSA-signed decisions (phone → Mac), an
// HMAC + signature pairing proof, and the relay's HTTP mailbox.
//
// Stdlib crypto only. Every encoding here is byte-exact with the Swift
// app; the vectors in testdata/phone/ pin it.
package phone

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Domain-separation strings (PROTOCOL §3, §4, §5).
const (
	SealInfo    = "dop-phone-seal-v1"
	DecisionTag = "dop-phone-decision-v1"
	PairTag     = "dop-phone-pair-v1"
	// CardTag prefixes the card bytes the admin signs (§3.1).
	CardTag = "dop-phone-card-v1\n"
)

// Card kinds and risks (PROTOCOL §3).
const (
	KindLease       = "lease"
	KindRemoteClaim = "remote-claim"
	KindTest        = "test"
	// KindAdminSetup finishes pairing: the phone joins the vault as an
	// admin of its own (§10, dop-4rd). Never shown as a question.
	KindAdminSetup = "admin-setup"
	// Local questions (dop-1rj) reuse the approval card kinds; the app
	// renders a kind it doesn't know generically.
	KindClaim       = "claim"
	KindPrintBearer = "print-bearer"

	RiskRoutine = "routine"
	RiskAmber   = "amber"
	RiskRed     = "red"

	Approve = "approve"
	Deny    = "deny"
)

// Skew is how far decided_at may sit outside [issued_at, expires_at].
const Skew = 2 * time.Minute

var b64 = base64.StdEncoding

// FormatTime is PROTOCOL §1 time: RFC 3339, UTC, whole seconds, Z.
func FormatTime(t time.Time) string { return t.UTC().Truncate(time.Second).Format(time.RFC3339) }

// ParseTime reads a §1 time.
func ParseTime(s string) (time.Time, error) { return time.Parse(time.RFC3339, s) }

// ParsePub decodes a b64 65-byte uncompressed P-256 point and checks it
// is on the curve.
func ParsePub(s string) ([]byte, error) {
	raw, err := b64.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("public key: not base64: %w", err)
	}
	if len(raw) != 65 || raw[0] != 0x04 {
		return nil, fmt.Errorf("public key: want a 65-byte uncompressed P-256 point, got %d bytes", len(raw))
	}
	if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	return raw, nil
}

// DeviceID is lowercase hex of the first 8 bytes of SHA-256(signing_pub).
func DeviceID(signingPub []byte) string {
	h := sha256.Sum256(signingPub)
	return hex.EncodeToString(h[:8])
}

// Fingerprint is SHA-256(signing_pub ‖ agreement_pub), first 4 bytes,
// uppercase hex, "XXXX-XXXX".
func Fingerprint(signingPub, agreementPub []byte) string {
	h := sha256.New()
	h.Write(signingPub)
	h.Write(agreementPub)
	s := strings.ToUpper(hex.EncodeToString(h.Sum(nil)[:4]))
	return s[:4] + "-" + s[4:]
}

// --- sealed envelope (§3) ---

// Envelope is the sealed request card as it travels.
type Envelope struct {
	V     int    `json:"v"`
	EPK   string `json:"epk"`
	Nonce string `json:"nonce"`
	CT    string `json:"ct"`
}

func sealKey(shared, epk, rpk []byte) ([]byte, error) {
	salt := make([]byte, 0, len(epk)+len(rpk))
	salt = append(append(salt, epk...), rpk...)
	return hkdf.Key(sha256.New, shared, salt, SealInfo, 32)
}

// Seal encrypts plaintext to the phone's agreement key A with a fresh
// ephemeral key and nonce.
func Seal(recipientPub, plaintext []byte) (Envelope, error) {
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return Envelope{}, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return Envelope{}, err
	}
	return SealWith(recipientPub, plaintext, eph, nonce)
}

// SealWith is Seal with a caller-chosen ephemeral key and nonce: the
// test-vector seam. Never reuse either outside tests.
func SealWith(recipientPub, plaintext []byte, eph *ecdh.PrivateKey, nonce []byte) (Envelope, error) {
	rpk, err := ecdh.P256().NewPublicKey(recipientPub)
	if err != nil {
		return Envelope{}, fmt.Errorf("seal: recipient key: %w", err)
	}
	if len(nonce) != 12 {
		return Envelope{}, errors.New("seal: nonce must be 12 bytes")
	}
	shared, err := eph.ECDH(rpk)
	if err != nil {
		return Envelope{}, err
	}
	epk := eph.PublicKey().Bytes()
	key, err := sealKey(shared, epk, recipientPub)
	if err != nil {
		return Envelope{}, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return Envelope{}, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, []byte(SealInfo))
	return Envelope{V: 1, EPK: b64.EncodeToString(epk), Nonce: b64.EncodeToString(nonce), CT: b64.EncodeToString(ct)}, nil
}

// Open is the phone side of Seal (tests, the fake device).
func Open(priv *ecdh.PrivateKey, env Envelope) ([]byte, error) {
	if env.V != 1 {
		return nil, fmt.Errorf("open: envelope v%d", env.V)
	}
	epk, err := ParsePub(env.EPK)
	if err != nil {
		return nil, fmt.Errorf("open: epk: %w", err)
	}
	nonce, err := b64.DecodeString(env.Nonce)
	if err != nil || len(nonce) != 12 {
		return nil, errors.New("open: bad nonce")
	}
	ct, err := b64.DecodeString(env.CT)
	if err != nil {
		return nil, errors.New("open: bad ct")
	}
	pub, _ := ecdh.P256().NewPublicKey(epk)
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	key, err := sealKey(shared, epk, priv.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, []byte(SealInfo))
}

func newGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// Card is the request card the phone renders (§3). Times are §1 strings
// so the JSON round-trips byte-for-byte with what the phone reads.
type Card struct {
	V         int      `json:"v"`
	RequestID string   `json:"request_id"`
	Kind      string   `json:"kind"`
	Title     string   `json:"title"`
	Subject   string   `json:"subject"`
	Who       string   `json:"who"`
	Where     string   `json:"where"`
	Touches   string   `json:"touches"`
	Effect    string   `json:"effect"`
	Options   []string `json:"options"`
	Default   string   `json:"default"`
	Risk      string   `json:"risk"`
	Nonce     string   `json:"nonce"`
	IssuedAt  string   `json:"issued_at"`
	ExpiresAt string   `json:"expires_at"`
	Vault     string   `json:"vault"`
	// Setup is only on admin-setup cards (§10).
	Setup *AdminSetup `json:"setup,omitempty"`
}

// AdminSetup is what the phone needs to join the vault as an admin
// (§10): never typed on the phone.
type AdminSetup struct {
	VaultURL  string `json:"vault_url"`
	SSHURL    string `json:"ssh_url"`
	PIN       string `json:"pin"`
	InviteID  string `json:"invite_id"`
	DeployKey bool   `json:"deploy_key"`
}

// SSHKeyLine checks the choice of an admin-setup approval: one
// `ssh-ed25519 <base64> [comment]` line, nothing else (§10).
func SSHKeyLine(s string) bool {
	if strings.ContainsAny(s, "\r\n") || len(s) > 400 {
		return false
	}
	f := strings.Fields(s)
	if len(f) < 2 || len(f) > 3 || f[0] != "ssh-ed25519" {
		return false
	}
	_, err := base64.StdEncoding.DecodeString(f[1])
	return err == nil
}

// Marshal is the card's plaintext. options is never null.
func (c Card) Marshal() ([]byte, error) {
	if c.Options == nil {
		c.Options = []string{}
	}
	if c.V == 0 {
		c.V = 1
	}
	return json.Marshal(c)
}

// SignedCard is the sealed plaintext (§3, §3.1): the card's exact JSON
// bytes, the admin's ed25519 key, and its signature over CardTag ‖ card.
type SignedCard struct {
	Card     string `json:"card"`
	AdminPub string `json:"admin_pub"`
	Sig      string `json:"sig"`
}

// CardMessage is what the admin signs: "dop-phone-card-v1\n" ‖ card bytes.
func CardMessage(cardBytes []byte) []byte {
	return append([]byte(CardTag), cardBytes...)
}

// SignCard wraps card bytes with the admin's signature. sign is the
// admin daemon's sign op (raw ed25519 over the bytes given).
func SignCard(cardBytes, adminPub []byte, sign func([]byte) ([]byte, error)) ([]byte, error) {
	if len(adminPub) != ed25519.PublicKeySize {
		return nil, errors.New("sign card: admin key must be 32 bytes")
	}
	sig, err := sign(CardMessage(cardBytes))
	if err != nil {
		return nil, fmt.Errorf("sign card: %w", err)
	}
	if !ed25519.Verify(adminPub, CardMessage(cardBytes), sig) {
		return nil, errors.New("sign card: the signature does not match the admin key")
	}
	return json.Marshal(SignedCard{Card: b64.EncodeToString(cardBytes), AdminPub: b64.EncodeToString(adminPub), Sig: b64.EncodeToString(sig)})
}

// OpenCard is the phone side of SignCard: the signer must be one of the
// trusted admin keys (learned from the QR's a=), the signature must
// verify. Returns the card and its exact bytes.
func OpenCard(plaintext []byte, trusted [][]byte) (Card, []byte, error) {
	var sc SignedCard
	if err := json.Unmarshal(plaintext, &sc); err != nil {
		return Card{}, nil, fmt.Errorf("card: %w", err)
	}
	pub, err1 := b64.DecodeString(sc.AdminPub)
	sig, err2 := b64.DecodeString(sc.Sig)
	cb, err3 := b64.DecodeString(sc.Card)
	if err1 != nil || err2 != nil || err3 != nil || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return Card{}, nil, errors.New("card: unsigned or malformed")
	}
	ok := false
	for _, t := range trusted {
		if bytes.Equal(t, pub) {
			ok = true
		}
	}
	if !ok {
		return Card{}, nil, errors.New("card: signed by an untrusted key")
	}
	if !ed25519.Verify(pub, CardMessage(cb), sig) {
		return Card{}, nil, errors.New("card: bad signature")
	}
	var c Card
	if err := json.Unmarshal(cb, &c); err != nil {
		return Card{}, nil, fmt.Errorf("card: %w", err)
	}
	return c, cb, nil
}

// NewNonce is a fresh 16-byte card nonce, b64.
func NewNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b64.EncodeToString(b)
}

// --- decision (§4) ---

// Decision is what the phone posts back.
type Decision struct {
	V         int    `json:"v"`
	RequestID string `json:"request_id"`
	Nonce     string `json:"nonce"`
	Decision  string `json:"decision"`
	Choice    string `json:"choice"`
	DeviceID  string `json:"device_id"`
	DecidedAt string `json:"decided_at"`
	Method    string `json:"method"`
	Signature string `json:"signature"`
}

// Message is the canonical signed text: seven lines, '\n', no trailing
// newline.
func (d Decision) Message() []byte {
	return []byte(strings.Join([]string{DecisionTag, d.RequestID, d.Nonce, d.Decision, d.Choice, d.DeviceID, d.DecidedAt}, "\n"))
}

// VerifySig checks an ECDSA P-256 / SHA-256 DER signature (b64) over msg.
func VerifySig(signingPub, msg []byte, sigB64 string) error {
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), signingPub)
	if err != nil {
		return fmt.Errorf("signing key: %w", err)
	}
	sig, err := b64.DecodeString(sigB64)
	if err != nil {
		return errors.New("signature is not base64")
	}
	h := sha256.Sum256(msg)
	if !ecdsa.VerifyASN1(pub, h[:], sig) {
		return errors.New("signature does not verify")
	}
	return nil
}

// Sign is the phone side (tests, the fake device): DER, b64.
func Sign(priv *ecdsa.PrivateKey, msg []byte) (string, error) {
	h := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, h[:])
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(sig), nil
}

// Expect is what the Mac knows about the question a decision answers.
// Empty Nonce skips the nonce check (approve-remote cannot know it; the
// watcher always sets it). Options nil = no options.
type Expect struct {
	RequestID string
	Nonce     string
	Options   []string
	IssuedAt  time.Time
	ExpiresAt time.Time
	Now       time.Time // zero = time.Now()
}

// Check runs every §4 rule except "paired in the vault" (the caller
// looked the device up to get signingPub): version, device id matches
// the key, signature, request id, nonce, decision, choice, time window.
func (d Decision) Check(signingPub []byte, e Expect) error {
	if d.V != 1 {
		return fmt.Errorf("decision v%d, want 1", d.V)
	}
	if DeviceID(signingPub) != d.DeviceID {
		return errors.New("device_id does not match the paired key")
	}
	if err := VerifySig(signingPub, d.Message(), d.Signature); err != nil {
		return err
	}
	if d.RequestID != e.RequestID {
		return fmt.Errorf("decision is for %q, not %q", d.RequestID, e.RequestID)
	}
	if e.Nonce != "" && d.Nonce != e.Nonce {
		return errors.New("nonce does not match the forwarded card")
	}
	switch d.Decision {
	case Approve:
		if len(e.Options) == 0 {
			if d.Choice != "" {
				return fmt.Errorf("choice %q on a question without options", d.Choice)
			}
		} else if !contains(e.Options, d.Choice) {
			return fmt.Errorf("choice %q is not one of %v", d.Choice, e.Options)
		}
	case Deny:
		if d.Choice != "" && !contains(e.Options, d.Choice) {
			return fmt.Errorf("choice %q is not one of %v", d.Choice, e.Options)
		}
	default:
		return fmt.Errorf("decision %q, want approve | deny", d.Decision)
	}
	at, err := ParseTime(d.DecidedAt)
	if err != nil {
		return fmt.Errorf("decided_at: %w", err)
	}
	now := e.Now
	if now.IsZero() {
		now = time.Now()
	}
	if !e.IssuedAt.IsZero() && at.Before(e.IssuedAt.Add(-Skew)) {
		return errors.New("decided before the question was asked")
	}
	if !e.ExpiresAt.IsZero() && at.After(e.ExpiresAt.Add(Skew)) {
		return errors.New("decided after the question expired")
	}
	if at.After(now.Add(Skew)) {
		return errors.New("decided_at is in the future")
	}
	return nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// --- pairing (§5) ---

// PairResponse is what the phone posts to /v1/pairings/{id}/response.
type PairResponse struct {
	DeviceID     string `json:"device_id"`
	Name         string `json:"name"`
	SigningPub   string `json:"signing_pub"`
	AgreementPub string `json:"agreement_pub"`
	InboxToken   string `json:"inbox_token"`
	MAC          string `json:"mac"`
	Signature    string `json:"signature"`
}

// PairMessage is the text both the MAC and the signature cover.
func PairMessage(pairID string, r PairResponse) []byte {
	return []byte(strings.Join([]string{PairTag, pairID, r.DeviceID, r.SigningPub, r.AgreementPub, r.InboxToken, r.Name}, "\n"))
}

// PairMAC is HMAC-SHA256(pair_secret, msg), b64.
func PairMAC(secret, msg []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(msg)
	return b64.EncodeToString(m.Sum(nil))
}

// PairedKeys are a verified pairing response's decoded keys.
type PairedKeys struct {
	SigningPub, AgreementPub []byte
	Fingerprint              string
}

// Verify checks a pairing response: both keys are P-256 points, the
// device id is derived from signing_pub, the MAC proves the phone read
// this QR, the signature proves it holds S. A name or token with a
// newline is refused (it would make the line framing ambiguous).
func (r PairResponse) Verify(pairID string, secret []byte) (PairedKeys, error) {
	if strings.ContainsAny(r.Name, "\n\r") || strings.ContainsAny(r.InboxToken, "\n\r") {
		return PairedKeys{}, errors.New("pairing: newline in name or token")
	}
	if r.InboxToken == "" {
		return PairedKeys{}, errors.New("pairing: no inbox token")
	}
	spub, err := ParsePub(r.SigningPub)
	if err != nil {
		return PairedKeys{}, fmt.Errorf("pairing: signing_pub: %w", err)
	}
	apub, err := ParsePub(r.AgreementPub)
	if err != nil {
		return PairedKeys{}, fmt.Errorf("pairing: agreement_pub: %w", err)
	}
	if DeviceID(spub) != r.DeviceID {
		return PairedKeys{}, errors.New("pairing: device_id is not derived from signing_pub")
	}
	msg := PairMessage(pairID, r)
	got, err := b64.DecodeString(r.MAC)
	if err != nil {
		return PairedKeys{}, errors.New("pairing: mac is not base64")
	}
	want, _ := b64.DecodeString(PairMAC(secret, msg))
	if !hmac.Equal(got, want) {
		return PairedKeys{}, errors.New("pairing: mac does not match this pairing code")
	}
	if err := VerifySig(spub, msg, r.Signature); err != nil {
		return PairedKeys{}, fmt.Errorf("pairing: %w", err)
	}
	return PairedKeys{SigningPub: spub, AgreementPub: apub, Fingerprint: Fingerprint(spub, apub)}, nil
}

// NewPairing returns a fresh pair_id (16 bytes hex) and pair_secret (32 bytes).
func NewPairing() (pairID string, secret []byte) {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	secret = make([]byte, 32)
	_, _ = rand.Read(secret)
	return hex.EncodeToString(id), secret
}

// PairLink is the QR payload (§5). Query values are strictly
// percent-encoded (a space is %20, never '+'). adminPub is the pairing
// admin's ed25519 key, the card signer the phone will trust (§3.1).
func PairLink(relay, pairID string, secret []byte, vaultLabel string, adminPub []byte) string {
	return "dopphone://pair?r=" + pctEncode(relay) + "&p=" + pairID +
		"&k=" + base64.RawURLEncoding.EncodeToString(secret) + "&n=" + pctEncode(vaultLabel) +
		"&a=" + base64.RawURLEncoding.EncodeToString(adminPub)
}

func pctEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// Printable drops control characters from text a phone sent (names),
// so it cannot drive the terminal.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}
