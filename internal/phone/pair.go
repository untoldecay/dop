package phone

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Pairing from the Mac's side (§5), shared by `dop phone pair` and the
// TUI's Pair phone flow: open a slot, show Link (QR), poll until the
// phone answers, verify, then confirm or refuse once the vault has the
// phone (or does not).

// PairSession is one open pairing slot.
type PairSession struct {
	Relay    *Relay
	RelayURL string
	ID       string
	Secret   []byte
	Link     string // dopphone://pair?… — the QR payload
}

// Errors a poll ends on (the slot is unusable; pair again).
var (
	ErrPairExpired = errors.New("the pairing slot expired — pair again")
	ErrPairTimeout = errors.New("no phone answered in time — pair again")
)

// StartPairing opens a slot on relayURL and builds the link. vaultLabel
// names this Mac on the phone; adminPub is the ed25519 key the phone
// will trust for cards (§3.1).
func StartPairing(ctx context.Context, relayURL, vaultLabel string, adminPub []byte) (*PairSession, error) {
	r := NewRelay(relayURL)
	id, secret := NewPairing()
	if _, err := r.CreatePairing(ctx, id); err != nil {
		return nil, fmt.Errorf("open a pairing slot on %s: %w", r.Base, err)
	}
	return &PairSession{Relay: r, RelayURL: r.Base, ID: id, Secret: secret,
		Link: PairLink(r.Base, id, secret, vaultLabel, adminPub)}, nil
}

// Poll reads the slot once: the phone's response when it answered,
// (nil, nil) while it waits. A transient relay error comes back as is
// (retry); ErrPairExpired and a confirmed/rejected slot are final.
func (s *PairSession) Poll(ctx context.Context) (*PairResponse, error) {
	p, err := s.Relay.GetPairing(ctx, s.ID)
	var ae *APIError
	switch {
	case errors.Is(err, ErrGone) || (errors.As(err, &ae) && ae.Status == 404):
		return nil, ErrPairExpired
	case err != nil:
		return nil, err
	case p.State == "responded" && p.Response != nil:
		return p.Response, nil
	case p.State == "confirmed" || p.State == "rejected":
		return nil, &FinalError{State: p.State}
	}
	return nil, nil
}

// FinalError: the slot was already confirmed or rejected.
type FinalError struct{ State string }

func (e *FinalError) Error() string { return "pairing slot already " + e.State }

// Final reports whether a Poll error ends the pairing (no retry).
func Final(err error) bool {
	var fe *FinalError
	return errors.Is(err, ErrPairExpired) || errors.Is(err, ErrPairTimeout) || errors.As(err, &fe)
}

// Wait polls every `every` until the phone answers or deadline passes;
// onRetry hears transient relay errors.
func (s *PairSession) Wait(ctx context.Context, deadline time.Time, every time.Duration, onRetry func(error)) (*PairResponse, error) {
	for {
		if time.Now().After(deadline) {
			return nil, ErrPairTimeout
		}
		resp, err := s.Poll(ctx)
		switch {
		case resp != nil:
			return resp, nil
		case Final(err):
			return nil, err
		case err != nil && onRetry != nil:
			onRetry(err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(every):
		}
	}
}

// Verify checks the phone's response against this slot's id and secret.
func (s *PairSession) Verify(r *PairResponse) (PairedKeys, error) { return r.Verify(s.ID, s.Secret) }

// Confirm tells the phone the Mac stored it (ok) or refused it.
func (s *PairSession) Confirm(ctx context.Context, ok bool) error {
	return s.Relay.ConfirmPairing(ctx, s.ID, ok)
}

// Label is the name stored for a paired phone: the operator's override,
// else the (printable) name the phone sent, else "iPhone".
func Label(r *PairResponse, override string) string {
	if override != "" {
		return override
	}
	if l := Printable(r.Name); l != "" {
		return l
	}
	return "iPhone"
}

// RelayURL is the relay a pairing uses: flagVal, else DOP_PHONE_RELAY,
// else pref (the phone_relay preference). "" when none is set.
func RelayURL(flagVal, pref string) string {
	if flagVal != "" {
		return strings.TrimRight(flagVal, "/")
	}
	if v := os.Getenv("DOP_PHONE_RELAY"); v != "" {
		return strings.TrimRight(v, "/")
	}
	return strings.TrimRight(pref, "/")
}

// VaultLabel names this admin Mac / vault on the phone's cards:
// DOP_PHONE_VAULT_LABEL, else the host name.
func VaultLabel() string {
	if v := os.Getenv("DOP_PHONE_VAULT_LABEL"); v != "" {
		return v
	}
	h, _ := os.Hostname()
	h = strings.TrimSuffix(h, ".local")
	if h == "" {
		h = "dop"
	}
	return h
}

// StoreRequest is what the TUI's Pair phone flow hands
// `dop phone __store-pairing` on stdin, after the approval passphrase
// line: the slot and the phone's answer, which the CLI verifies again.
type StoreRequest struct {
	RelayURL string       `json:"relay_url"`
	PairID   string       `json:"pair_id"`
	Secret   []byte       `json:"secret"`
	Name     string       `json:"name,omitempty"`
	Response PairResponse `json:"response"`
}

// StoreRequest builds the save request for the phone's response r.
func (s *PairSession) StoreRequest(r *PairResponse, name string) StoreRequest {
	return StoreRequest{RelayURL: s.RelayURL, PairID: s.ID, Secret: s.Secret, Name: name, Response: *r}
}
