package phone

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrGone is a 410 from the relay: the item was cancelled or expired.
var ErrGone = errors.New("relay: gone (cancelled or expired)")

// APIError is any other non-2xx answer.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("relay: %d %s", e.Status, e.Message)
	}
	return fmt.Sprintf("relay: HTTP %d", e.Status)
}

// Relay is the Mac's client for the PROTOCOL §6 endpoints it uses.
type Relay struct {
	Base string // e.g. https://relay.example.com (no /v1)
	HTTP *http.Client
}

// NewRelay returns a client with a short timeout.
func NewRelay(base string) *Relay {
	return &Relay{Base: strings.TrimRight(base, "/"), HTTP: &http.Client{Timeout: 15 * time.Second}}
}

// Health is GET /v1/health.
type Health struct {
	OK      bool   `json:"ok"`
	APNS    bool   `json:"apns"`
	Version string `json:"version"`
}

// Pairing is GET /v1/pairings/{id}.
type Pairing struct {
	State     string        `json:"state"` // waiting | responded | confirmed | rejected
	Response  *PairResponse `json:"response"`
	ExpiresAt string        `json:"expires_at"`
}

func (r *Relay) do(ctx context.Context, method, path, token string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.Base+path, rd)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	hc := r.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusGone {
		return resp.StatusCode, ErrGone
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return resp.StatusCode, &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	if out != nil && resp.StatusCode != http.StatusNoContent && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("relay: bad JSON: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// Health checks the relay is up.
func (r *Relay) Health(ctx context.Context) (Health, error) {
	var h Health
	_, err := r.do(ctx, http.MethodGet, "/v1/health", "", nil, &h)
	return h, err
}

// CreatePairing opens a pairing slot.
func (r *Relay) CreatePairing(ctx context.Context, pairID string) (expiresAt string, err error) {
	var out struct {
		ExpiresAt string `json:"expires_at"`
	}
	_, err = r.do(ctx, http.MethodPost, "/v1/pairings", "", map[string]string{"pair_id": pairID}, &out)
	return out.ExpiresAt, err
}

// GetPairing reads a pairing slot.
func (r *Relay) GetPairing(ctx context.Context, pairID string) (Pairing, error) {
	var p Pairing
	_, err := r.do(ctx, http.MethodGet, "/v1/pairings/"+url.PathEscape(pairID), "", nil, &p)
	return p, err
}

// ConfirmPairing tells the phone the Mac stored it (ok) or refused.
func (r *Relay) ConfirmPairing(ctx context.Context, pairID string, ok bool) error {
	_, err := r.do(ctx, http.MethodPost, "/v1/pairings/"+url.PathEscape(pairID)+"/confirm", "", map[string]bool{"ok": ok}, nil)
	return err
}

// PostInbox drops a sealed card in the device's inbox; returns item_id.
func (r *Relay) PostInbox(ctx context.Context, deviceID, inboxToken, expiresAt string, env Envelope) (string, error) {
	var out struct {
		ItemID string `json:"item_id"`
	}
	body := map[string]any{"expires_at": expiresAt, "envelope": env}
	if _, err := r.do(ctx, http.MethodPost, "/v1/devices/"+url.PathEscape(deviceID)+"/inbox", inboxToken, body, &out); err != nil {
		return "", err
	}
	if out.ItemID == "" {
		return "", errors.New("relay: no item_id")
	}
	return out.ItemID, nil
}

// GetDecision returns the decision, nil when none yet, ErrGone when the
// item was cancelled or expired.
func (r *Relay) GetDecision(ctx context.Context, itemID, inboxToken string) (*Decision, error) {
	var d Decision
	code, err := r.do(ctx, http.MethodGet, "/v1/items/"+url.PathEscape(itemID)+"/decision", inboxToken, nil, &d)
	if err != nil {
		return nil, err
	}
	if code == http.StatusNoContent {
		return nil, nil
	}
	return &d, nil
}

// DeleteItem cancels an item (answered elsewhere / expired on the Mac).
func (r *Relay) DeleteItem(ctx context.Context, itemID, inboxToken string) error {
	_, err := r.do(ctx, http.MethodDelete, "/v1/items/"+url.PathEscape(itemID), inboxToken, nil, nil)
	if errors.Is(err, ErrGone) {
		return nil
	}
	return err
}
