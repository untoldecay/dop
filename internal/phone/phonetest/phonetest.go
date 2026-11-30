// Package phonetest is an in-memory relay (PROTOCOL §6) and a software
// phone, for dop's unit tests and the e2e helper. Not a production
// relay: no APNs, no rate limits, no persistence.
package phonetest

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/fray/dop/internal/phone"
)

// --- relay ---

type pairing struct {
	State     string              `json:"state"`
	Response  *phone.PairResponse `json:"response"`
	ExpiresAt string              `json:"expires_at"`
}

type device struct {
	signingPub  string
	deviceToken string
	inboxToken  string
}

type Item struct {
	ItemID    string          `json:"item_id"`
	DeviceID  string          `json:"-"`
	CreatedAt string          `json:"created_at"`
	ExpiresAt string          `json:"expires_at"`
	Envelope  phone.Envelope  `json:"envelope"`
	Decision  *phone.Decision `json:"-"`
	Cancelled bool            `json:"-"`
}

// Relay is the fake relay. Mount it with httptest.NewServer(r).
type Relay struct {
	mu       sync.Mutex
	pairings map[string]*pairing
	devices  map[string]*device
	items    map[string]*Item
	// Deleted counts DELETE /v1/items calls per item id.
	Deleted map[string]int
	// Posts counts inbox posts per device id.
	Posts map[string]int
}

func NewRelay() *Relay {
	return &Relay{pairings: map[string]*pairing{}, devices: map[string]*device{}, items: map[string]*Item{},
		Deleted: map[string]int{}, Posts: map[string]int{}}
}

func token() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hexID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

// Items returns a snapshot of every item (tests).
func (s *Relay) Items() []Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Item
	for _, it := range s.items {
		out = append(out, *it)
	}
	return out
}

func (s *Relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 2 || parts[0] != "v1" {
		fail(w, 404, "not found")
		return
	}
	for i := range parts {
		parts[i], _ = url.PathUnescape(parts[i])
	}
	now := time.Now()
	switch {
	case r.Method == "GET" && len(parts) == 2 && parts[1] == "health":
		writeJSON(w, 200, map[string]any{"ok": true, "apns": false, "version": "phonetest"})

	case r.Method == "POST" && len(parts) == 2 && parts[1] == "pairings":
		var in struct {
			PairID string `json:"pair_id"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.PairID == "" {
			fail(w, 400, "pair_id")
			return
		}
		if _, ok := s.pairings[in.PairID]; ok {
			fail(w, 409, "exists")
			return
		}
		p := &pairing{State: "waiting", ExpiresAt: phone.FormatTime(now.Add(10 * time.Minute))}
		s.pairings[in.PairID] = p
		writeJSON(w, 201, map[string]string{"expires_at": p.ExpiresAt})

	case len(parts) >= 3 && parts[1] == "pairings":
		p, ok := s.pairings[parts[2]]
		if !ok {
			fail(w, 404, "no pairing")
			return
		}
		switch {
		case r.Method == "GET" && len(parts) == 3:
			writeJSON(w, 200, p)
		case r.Method == "POST" && len(parts) == 4 && parts[3] == "response":
			if p.State != "waiting" {
				fail(w, 409, "not waiting")
				return
			}
			var resp phone.PairResponse
			if json.NewDecoder(r.Body).Decode(&resp) != nil {
				fail(w, 400, "body")
				return
			}
			p.Response, p.State = &resp, "responded"
			w.WriteHeader(204)
		case r.Method == "POST" && len(parts) == 4 && parts[3] == "confirm":
			if p.State != "responded" {
				fail(w, 409, "not responded")
				return
			}
			var in struct {
				OK bool `json:"ok"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			p.State = map[bool]string{true: "confirmed", false: "rejected"}[in.OK]
			w.WriteHeader(204)
		default:
			fail(w, 404, "not found")
		}

	case r.Method == "POST" && len(parts) == 2 && parts[1] == "devices":
		var in struct {
			DeviceID   string `json:"device_id"`
			SigningPub string `json:"signing_pub"`
			Name       string `json:"name"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			fail(w, 400, "body")
			return
		}
		raw, err := phone.ParsePub(in.SigningPub)
		if err != nil || phone.DeviceID(raw) != in.DeviceID {
			fail(w, 400, "device_id")
			return
		}
		if _, ok := s.devices[in.DeviceID]; ok {
			fail(w, 409, "exists")
			return
		}
		d := &device{signingPub: in.SigningPub, deviceToken: token(), inboxToken: token()}
		s.devices[in.DeviceID] = d
		writeJSON(w, 201, map[string]string{"device_token": d.deviceToken, "inbox_token": d.inboxToken})

	case len(parts) == 4 && parts[1] == "devices" && parts[3] == "inbox":
		d, ok := s.devices[parts[2]]
		if !ok {
			fail(w, 404, "no device")
			return
		}
		switch r.Method {
		case "POST":
			if bearer(r) != d.inboxToken {
				fail(w, 401, "inbox token")
				return
			}
			var in struct {
				ExpiresAt string         `json:"expires_at"`
				Envelope  phone.Envelope `json:"envelope"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				fail(w, 400, "body")
				return
			}
			it := &Item{ItemID: hexID(), DeviceID: parts[2], CreatedAt: phone.FormatTime(now), ExpiresAt: in.ExpiresAt, Envelope: in.Envelope}
			s.items[it.ItemID] = it
			s.Posts[parts[2]]++
			writeJSON(w, 201, map[string]string{"item_id": it.ItemID})
		case "GET":
			if bearer(r) != d.deviceToken {
				fail(w, 401, "device token")
				return
			}
			out := []Item{}
			for _, it := range s.items {
				if it.DeviceID == parts[2] && it.Decision == nil && !it.Cancelled && !expired(it, now) {
					out = append(out, *it)
				}
			}
			writeJSON(w, 200, map[string]any{"items": out})
		default:
			fail(w, 404, "not found")
		}

	case len(parts) >= 3 && parts[1] == "items":
		it, ok := s.items[parts[2]]
		if !ok {
			fail(w, 404, "no item")
			return
		}
		d := s.devices[it.DeviceID]
		switch {
		case r.Method == "POST" && len(parts) == 4 && parts[3] == "decision":
			if bearer(r) != d.deviceToken {
				fail(w, 401, "device token")
				return
			}
			if it.Decision != nil || it.Cancelled {
				fail(w, 409, "decided or cancelled")
				return
			}
			if expired(it, now) {
				fail(w, 410, "expired")
				return
			}
			var dec phone.Decision
			if json.NewDecoder(r.Body).Decode(&dec) != nil {
				fail(w, 400, "body")
				return
			}
			it.Decision = &dec
			w.WriteHeader(204)
		case r.Method == "GET" && len(parts) == 4 && parts[3] == "decision":
			if bearer(r) != d.inboxToken {
				fail(w, 401, "inbox token")
				return
			}
			if it.Cancelled || (it.Decision == nil && expired(it, now)) {
				fail(w, 410, "gone")
				return
			}
			if it.Decision == nil {
				w.WriteHeader(204)
				return
			}
			writeJSON(w, 200, it.Decision)
		case r.Method == "DELETE" && len(parts) == 3:
			if bearer(r) != d.inboxToken {
				fail(w, 401, "inbox token")
				return
			}
			it.Cancelled = true
			s.Deleted[it.ItemID]++
			w.WriteHeader(204)
		default:
			fail(w, 404, "not found")
		}
	default:
		fail(w, 404, "not found")
	}
}

func expired(it *Item, now time.Time) bool {
	t, err := phone.ParseTime(it.ExpiresAt)
	return err == nil && now.After(t)
}

// --- phone ---

// Phone is a software phone: key S (signing) and key A (agreement).
type Phone struct {
	Name        string
	Signing     *ecdsa.PrivateKey
	Agreement   *ecdh.PrivateKey
	DeviceToken string
	InboxToken  string
	Method      string // decision method, default "simulator"
	// Trusted are the admin ed25519 keys whose cards this phone lists
	// (from the pairing link's a=). Others are dropped (§3.1).
	Trusted [][]byte
	// Dropped counts items dropped as unsigned / untrusted / unreadable.
	Dropped int
}

// NewPhone makes fresh keys.
func NewPhone(name string) *Phone {
	s, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a, _ := ecdh.P256().GenerateKey(rand.Reader)
	return &Phone{Name: name, Signing: s, Agreement: a, Method: "simulator"}
}

// LoadPhone rebuilds a phone from its raw private scalars (b64).
func LoadPhone(name, signingPriv, agreementPriv string) (*Phone, error) {
	sb, err := base64.StdEncoding.DecodeString(signingPriv)
	if err != nil {
		return nil, err
	}
	ab, err := base64.StdEncoding.DecodeString(agreementPriv)
	if err != nil {
		return nil, err
	}
	s, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), sb)
	if err != nil {
		return nil, err
	}
	a, err := ecdh.P256().NewPrivateKey(ab)
	if err != nil {
		return nil, err
	}
	return &Phone{Name: name, Signing: s, Agreement: a, Method: "simulator"}, nil
}

// Raw returns the private scalars, b64 (to save a phone between e2e steps).
func (p *Phone) Raw() (signingPriv, agreementPriv string) {
	sb, _ := p.Signing.Bytes()
	return base64.StdEncoding.EncodeToString(sb), base64.StdEncoding.EncodeToString(p.Agreement.Bytes())
}

func (p *Phone) SigningPub() []byte {
	b, _ := p.Signing.PublicKey.Bytes()
	return b
}
func (p *Phone) AgreementPub() []byte { return p.Agreement.PublicKey().Bytes() }
func (p *Phone) DeviceID() string     { return phone.DeviceID(p.SigningPub()) }

// PairResponse builds the signed, MAC'd pairing response.
func (p *Phone) PairResponse(pairID string, secret []byte) phone.PairResponse {
	r := phone.PairResponse{DeviceID: p.DeviceID(), Name: p.Name,
		SigningPub:   base64.StdEncoding.EncodeToString(p.SigningPub()),
		AgreementPub: base64.StdEncoding.EncodeToString(p.AgreementPub()), InboxToken: p.InboxToken}
	msg := phone.PairMessage(pairID, r)
	r.MAC = phone.PairMAC(secret, msg)
	r.Signature, _ = phone.Sign(p.Signing, msg)
	return r
}

// Decide signs a decision for a card.
func (p *Phone) Decide(c phone.Card, decision, choice string, at time.Time) phone.Decision {
	d := phone.Decision{V: 1, RequestID: c.RequestID, Nonce: c.Nonce, Decision: decision, Choice: choice,
		DeviceID: p.DeviceID(), DecidedAt: phone.FormatTime(at), Method: p.Method}
	d.Signature, _ = phone.Sign(p.Signing, d.Message())
	return d
}

// Client is the phone's side of the relay API.
type Client struct {
	Base string
	HTTP *http.Client
}

func (c Client) call(method, path, tok string, body, out any) (int, error) {
	var rd *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	} else {
		rd = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, strings.TrimRight(c.Base, "/")+path, rd)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("relay %s %s: %d", method, path, resp.StatusCode)
	}
	if out != nil && resp.StatusCode != 204 {
		return resp.StatusCode, json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode, nil
}

// Register is POST /v1/devices.
func (c Client) Register(p *Phone) error {
	var out struct {
		DeviceToken string `json:"device_token"`
		InboxToken  string `json:"inbox_token"`
	}
	_, err := c.call("POST", "/v1/devices", "", map[string]string{"device_id": p.DeviceID(),
		"signing_pub": base64.StdEncoding.EncodeToString(p.SigningPub()), "name": p.Name}, &out)
	p.DeviceToken, p.InboxToken = out.DeviceToken, out.InboxToken
	return err
}

// Link is a parsed dopphone://pair link.
type Link struct {
	Relay, PairID, VaultLabel string
	Secret, AdminPub          []byte
}

// ParseLink reads a dopphone://pair link; a= (the admin key) is required.
func ParseLink(link string) (Link, error) {
	var l Link
	u, err := url.Parse(link)
	if err != nil {
		return l, err
	}
	if u.Scheme != "dopphone" || u.Host != "pair" {
		return l, errors.New("not a dopphone://pair link")
	}
	// Strict percent-decoding (never '+' as space), like URLComponents.
	vals := map[string]string{}
	for _, kv := range strings.Split(u.RawQuery, "&") {
		k, v, _ := strings.Cut(kv, "=")
		dv, e := url.PathUnescape(v)
		if e != nil {
			return l, e
		}
		vals[k] = dv
	}
	l.Relay, l.PairID, l.VaultLabel = vals["r"], vals["p"], vals["n"]
	if l.Secret, err = base64.RawURLEncoding.DecodeString(vals["k"]); err != nil {
		return l, err
	}
	if l.AdminPub, err = base64.RawURLEncoding.DecodeString(vals["a"]); err != nil || len(l.AdminPub) != 32 {
		return l, errors.New("link: a= must be a 32-byte ed25519 key")
	}
	return l, nil
}

// Pair runs the phone's whole pairing side from a link: register, post
// the response, wait for confirm. Returns the final state.
func (c Client) Pair(p *Phone, link string, wait time.Duration) (string, error) {
	l, err := ParseLink(link)
	if err != nil {
		return "", err
	}
	pairID, secret := l.PairID, l.Secret
	if p.InboxToken == "" {
		if err := c.Register(p); err != nil {
			return "", err
		}
	}
	if _, err := c.call("POST", "/v1/pairings/"+pairID+"/response", "", p.PairResponse(pairID, secret), nil); err != nil {
		return "", err
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		var st pairing
		if _, err := c.call("GET", "/v1/pairings/"+pairID, "", nil, &st); err != nil {
			return "", err
		}
		if st.State == "confirmed" || st.State == "rejected" {
			if st.State == "confirmed" {
				p.Trusted = append(p.Trusted, l.AdminPub)
			}
			return st.State, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "", errors.New("pairing: no confirm from the Mac")
}

// Inbox is the open cards waiting for this phone that a trusted admin
// signed. Anything else is dropped, like the app does (§3.1).
func (c Client) Inbox(p *Phone) ([]Item, []phone.Card, error) {
	var out struct {
		Items []Item `json:"items"`
	}
	if _, err := c.call("GET", "/v1/devices/"+p.DeviceID()+"/inbox", p.DeviceToken, nil, &out); err != nil {
		return nil, nil, err
	}
	var items []Item
	var cards []phone.Card
	for _, it := range out.Items {
		card, err := p.OpenItem(it.Envelope)
		if err != nil {
			p.Dropped++ // "dropped unsigned item"
			continue
		}
		items = append(items, it)
		cards = append(cards, card)
	}
	return items, cards, nil
}

// OpenItem decrypts an envelope and checks the admin's card signature.
func (p *Phone) OpenItem(env phone.Envelope) (phone.Card, error) {
	pt, err := phone.Open(p.Agreement, env)
	if err != nil {
		return phone.Card{}, err
	}
	card, _, err := phone.OpenCard(pt, p.Trusted)
	return card, err
}

// PostDecision answers an item.
func (c Client) PostDecision(p *Phone, itemID string, d phone.Decision) error {
	_, err := c.call("POST", "/v1/items/"+itemID+"/decision", p.DeviceToken, d, nil)
	return err
}

// Fingerprint as the phone shows it.
func (p *Phone) Fingerprint() string { return phone.Fingerprint(p.SigningPub(), p.AgreementPub()) }
