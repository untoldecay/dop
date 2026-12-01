// Local approvals on paired phones (dop-1rj). When the session daemon
// asks the operator at the Mac (the dialog behind `dop use` and a local
// `dop claim`), the same question goes, signed and sealed, to every
// phone this admin paired. The daemon races the dialog against
// localPhones.ask; the first answer wins.
//
// Unlike the watcher's remote questions there is no approve-remote to
// run afterwards: the daemon itself is the one deciding, so the phone's
// answer is verified here, in the daemon, against the paired key in the
// vault and the card this forward sent (request id, fresh nonce,
// choice, time window), and used once.

package dopcli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fray/dop/internal/admin"
	"github.com/fray/dop/internal/audit"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/phone"
	"github.com/fray/dop/internal/userprefs"
	"github.com/fray/dop/internal/vault"
)

type localPhones struct {
	paths  *config.Paths
	label  string
	phones func() map[string]vault.Phone // nil / empty when the vault can't be read
	signer func() (*cardSigner, error)
	now    func() time.Time
	poll   time.Duration

	mu       sync.Mutex
	cached   map[string]vault.Phone // the last phones() read, for cacheFor
	cachedAt time.Time
	cacheFor time.Duration // paired() then ask() read the vault once
}

func newLocalPhones(paths *config.Paths) *localPhones {
	b := newPhoneBridge(paths, nil)
	return &localPhones{paths: paths, label: b.label, phones: b.phones, signer: b.signer, now: time.Now,
		poll: envDuration("DOP_PHONE_POLL", 2*time.Second), cacheFor: 20 * time.Second}
}

// forwarder is what the session daemon gets.
func (l *localPhones) forwarder() admin.PhoneForwarder {
	return admin.PhoneForwarder{Ask: l.ask, Paired: l.paired,
		Wait: func() time.Duration { return userprefs.Load(l.paths).PhoneLocalWait() }}
}

// mine is the phones a card from this admin would reach.
func (l *localPhones) mine() (map[string]vault.Phone, *cardSigner) {
	if os.Getenv("DOP_NO_PHONE") == "1" {
		return nil, nil
	}
	now := time.Now()
	l.mu.Lock()
	all := l.cached
	if all == nil || l.cacheFor <= 0 || now.Sub(l.cachedAt) > l.cacheFor {
		l.mu.Unlock()
		all = l.phones()
		l.mu.Lock()
		l.cached, l.cachedAt = all, now
	}
	l.mu.Unlock()
	if len(all) == 0 {
		return nil, nil
	}
	signer, err := l.signer()
	if err != nil {
		return nil, nil
	}
	out := map[string]vault.Phone{}
	for id, p := range all {
		// The phone trusts the key of the admin that paired it; another
		// admin's cards would be dropped there.
		if p.PairedBy == "" || strings.EqualFold(p.PairedBy, hex.EncodeToString(signer.pub)) {
			out[id] = p
		}
	}
	return out, signer
}

// paired says whether a local question would reach a phone now.
func (l *localPhones) paired() bool {
	p, _ := l.mine()
	return len(p) > 0
}

type localForward struct {
	deviceID, itemID string
	phone            vault.Phone
	card             phone.Card
	gone             bool // the relay dropped the item
	spent            bool // an answer came back (used or refused)
}

// ask implements admin.PhoneAsker.
func (l *localPhones) ask(ctx context.Context, q admin.PhoneQuestion) (admin.PhoneAnswer, bool) {
	phones, signer := l.mine()
	if len(phones) == 0 {
		return admin.PhoneAnswer{}, false
	}
	now := l.now
	if now == nil {
		now = time.Now
	}
	rid := make([]byte, 8)
	_, _ = rand.Read(rid)
	id := "local:" + hex.EncodeToString(rid)
	issued := now()

	ids := make([]string, 0, len(phones))
	for d := range phones {
		ids = append(ids, d)
	}
	sort.Strings(ids)
	var fwds []*localForward
	postCtx, cancelPost := context.WithTimeout(ctx, 20*time.Second)
	for _, dev := range ids {
		p := phones[dev]
		card := phoneCardOf(id, q.Card, phone.NewNonce(), issued, l.label) // a fresh nonce per forward
		itemID, err := forwardCard(postCtx, dev, p, card, signer)
		if err != nil {
			continue
		}
		fwds = append(fwds, &localForward{deviceID: dev, itemID: itemID, phone: p, card: card})
		audit.Append(l.paths, audit.Event{Kind: audit.EventPhoneForwarded, Subject: card.Subject,
			Extra: map[string]string{"device_id": dev, "kind": card.Kind, "id": id, "surface": "local"}})
	}
	cancelPost()
	if len(fwds) == 0 {
		return admin.PhoneAnswer{}, false
	}
	// Whatever happens next, take the cards back: answered at the dialog,
	// by another phone, refused, or expired.
	defer func() {
		dctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, f := range fwds {
			if !f.gone {
				_ = phone.NewRelay(f.phone.RelayURL).DeleteItem(dctx, f.itemID, f.phone.InboxToken)
			}
		}
	}()

	poll := l.poll
	if poll <= 0 {
		poll = 2 * time.Second
	}
	for {
		open := 0
		for _, f := range fwds {
			if f.gone || f.spent {
				continue
			}
			d, err := phone.NewRelay(f.phone.RelayURL).GetDecision(ctx, f.itemID, f.phone.InboxToken)
			if errors.Is(err, phone.ErrGone) {
				f.gone = true
				continue
			}
			if err != nil || d == nil {
				open++
				continue
			}
			f.spent = true // each (request id, nonce) is used once, good or bad
			result, err := checkForwarded(*d, f.deviceID, f.phone, f.card)
			audit.Append(l.paths, audit.Event{Kind: audit.EventPhoneDecision, Subject: f.card.Subject,
				Extra: map[string]string{"device_id": f.deviceID, "method": d.Method, "result": result, "id": id, "surface": "local"}})
			if err != nil {
				continue // a bad answer is ignored; the dialog (or another phone) still decides
			}
			return admin.PhoneAnswer{Approved: d.Decision == phone.Approve, Choice: d.Choice, DeviceID: f.deviceID, Method: d.Method}, true
		}
		if open == 0 {
			return admin.PhoneAnswer{}, false // every card answered badly or dropped
		}
		select {
		case <-ctx.Done():
			return admin.PhoneAnswer{}, false
		case <-time.After(poll):
		}
	}
}
