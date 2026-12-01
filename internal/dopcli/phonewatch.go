// Phone forwarding for the approval watcher (dop-cd4.1, dop-ios
// PROTOCOL §7). Every open question goes, once per paired phone, as a
// card sealed to that phone and posted to its relay inbox. Each tick
// (and on the dialog's short close-check cadence) the bridge polls the
// relay for answers, verifies them against what it forwarded, and runs
// the same approve-remote command the dialog runs — with the signed
// decision in a 0600 temp file instead of the passphrase. approve-remote
// verifies that file again on its own.

package dopcli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fray/dop/internal/approvalcard"
	"github.com/fray/dop/internal/audit"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/phone"
	"github.com/fray/dop/internal/vault"
)

// phoneForward is one card in one phone's inbox. The nonce, request id,
// options and expiry stay here, in memory: they are what an answer must
// match.
type phoneForward struct {
	qid, deviceID, itemID string
	phone                 vault.Phone
	card                  phone.Card
	q                     pendingQuestion
	gone                  bool // the relay dropped the item (expired / cancelled)
	spent                 bool // an answer came back and was refused; not re-sent
}

type phoneBridge struct {
	mu      sync.Mutex
	paths   *config.Paths
	label   string
	phones  func() map[string]vault.Phone // paired phones, nil when the vault can't be read
	signer  func() (*cardSigner, error)   // this admin's card signer (the daemon's key)
	run     func(args []string, stdin string) error
	now     func() time.Time
	fwd     map[string]*phoneForward // key: question id + " " + device id
	settled map[string]bool          // question ids a phone answered
	retryAt map[string]time.Time     // a failed post waits a minute
	last    string                   // for the watcher status line
	// strict (approver host, dop-jhc): forward only to phones whose
	// paired_by is this admin — a phone with no paired_by gets nothing.
	strict bool
	// via tags the audit events ("approver-host"); "" = none.
	via string
	// recheck pulls the vault and says whether question qid is still
	// open. Before acting on a phone's answer, and after an approve
	// that failed: a question the Mac (or another admin) answered in
	// the meantime is settled as "answered elsewhere" instead of being
	// approved twice or forwarded again with a fresh nonce. nil = skip.
	recheck func(qid string) bool
	// eligible is how many phones the last sync could forward to.
	eligible atomic.Int64
}

func newPhoneBridge(paths *config.Paths, run func([]string, string) error) *phoneBridge {
	b := &phoneBridge{paths: paths, label: phoneVaultLabel(), run: run}
	b.phones = func() map[string]vault.Phone {
		client, err := requireAdminSession(paths)
		if err != nil {
			return nil
		}
		v, _, err := loadVaultViaDaemon(client, paths)
		if err != nil {
			return nil
		}
		return v.Phones
	}
	b.signer = func() (*cardSigner, error) {
		client, err := requireAdminSession(paths)
		if err != nil {
			return nil, err
		}
		return adminCardSigner(client)
	}
	return b
}

func (b *phoneBridge) init() {
	if b.fwd == nil {
		b.fwd, b.settled, b.retryAt = map[string]*phoneForward{}, map[string]bool{}, map[string]time.Time{}
	}
	if b.now == nil {
		b.now = time.Now
	}
}

// outstanding says whether a card is waiting for an answer somewhere.
func (b *phoneBridge) outstanding() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, f := range b.fwd {
		if !f.gone && !f.spent {
			return true
		}
	}
	return false
}

// phoneCardFor maps an approval card onto the wire card (§3).
func phoneCardFor(q pendingQuestion, nonce string, now time.Time, vaultLabel string) phone.Card {
	return phoneCardOf(q.id, q.card, nonce, now, vaultLabel)
}

// phoneCardOf is phoneCardFor for any question id. The wire card has
// no code row; a code to compare (the local claim's SAS) rides in who.
func phoneCardOf(id string, c approvalcard.Card, nonce string, now time.Time, vaultLabel string) phone.Card {
	title := strings.TrimPrefix(c.Title(), "DOP — ")
	if r, n := utf8.DecodeRuneInString(title); n > 0 {
		title = string(unicode.ToUpper(r)) + title[n:]
	}
	opts := []string{}
	def := ""
	for _, o := range c.Options {
		opts = append(opts, o.Value)
	}
	if len(opts) > 0 && c.Default >= 0 && c.Default < len(opts) {
		def = opts[c.Default]
	}
	exp := c.Expires
	if exp.IsZero() {
		exp = now.Add(15 * time.Minute)
	}
	who := c.Who
	if c.Code != "" {
		who = strings.TrimPrefix(who+" · code "+c.Code, " · ")
	}
	return phone.Card{V: 1, RequestID: id, Kind: string(c.Kind), Title: title, Subject: c.Subject, Who: who,
		Where: c.Where, Touches: c.Touches, Effect: c.Effect(), Options: opts, Default: def,
		Risk:  string(c.Mood()), // lease / remote-claim / claim: routine; print-bearer: red
		Nonce: nonce, IssuedAt: phone.FormatTime(now), ExpiresAt: phone.FormatTime(exp), Vault: vaultLabel}
}

// sync forwards, polls, acts and cancels. It returns true when it ran an
// approve or a reject (the caller re-scans).
func (b *phoneBridge) sync(qs []pendingQuestion) bool {
	if os.Getenv("DOP_NO_PHONE") == "1" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	open := map[string]bool{}
	for _, q := range qs {
		open[q.id] = true
	}
	// Answered elsewhere, expired, or answered by another phone: take
	// the card back from the relay.
	for k, f := range b.fwd {
		if !open[f.qid] || b.settled[f.qid] {
			b.drop(ctx, k, f)
		}
	}
	for id := range b.settled {
		if !open[id] {
			delete(b.settled, id)
		}
	}
	var phones map[string]vault.Phone
	if b.strict {
		// The approver host reports how many phones it can reach even
		// when nothing is asked.
		phones = b.phones()
		n := 0
		if s, err := b.signer(); err == nil {
			for _, p := range phones {
				if b.forwardsTo(p, s.pub) {
					n++
				}
			}
		}
		b.eligible.Store(int64(n))
	}
	if len(qs) == 0 {
		return false
	}
	if phones == nil {
		phones = b.phones()
	}
	for k, f := range b.fwd {
		if _, ok := phones[f.deviceID]; !ok {
			b.drop(ctx, k, f)
		}
	}

	acted := false
	for k, f := range b.fwd {
		if f.gone || f.spent || b.settled[f.qid] {
			continue
		}
		d, err := phone.NewRelay(f.phone.RelayURL).GetDecision(ctx, f.itemID, f.phone.InboxToken)
		if errors.Is(err, phone.ErrGone) {
			f.gone = true
			continue
		}
		if err != nil || d == nil {
			continue
		}
		if b.handle(k, f, *d) {
			acted = true
		}
	}
	for k, f := range b.fwd {
		if b.settled[f.qid] {
			b.drop(ctx, k, f)
		}
	}

	now := b.now()
	var signer *cardSigner
	for _, q := range qs {
		if b.settled[q.id] || q.deviceArgs == nil {
			continue
		}
		for id, p := range phones {
			if signer == nil {
				s, err := b.signer()
				if err != nil {
					b.last = "cannot sign cards: " + err.Error()
					return acted
				}
				signer = s
			}
			// The phone trusts the key of the admin that paired it (the
			// QR's a=); another admin's cards would be dropped.
			if !b.forwardsTo(p, signer.pub) {
				continue
			}
			k := q.id + " " + id
			if _, ok := b.fwd[k]; ok {
				continue
			}
			if t, ok := b.retryAt[k]; ok && now.Before(t) {
				continue
			}
			card := phoneCardFor(q, phone.NewNonce(), now, b.label)
			itemID, err := forwardCard(ctx, id, p, card, signer)
			if err != nil {
				b.retryAt[k] = now.Add(time.Minute)
				b.last = fmt.Sprintf("forward to %s failed: %v", p.Name, err)
				continue
			}
			delete(b.retryAt, k)
			b.fwd[k] = &phoneForward{qid: q.id, deviceID: id, itemID: itemID, phone: p, card: card, q: q}
			audit.Append(b.paths, audit.Event{Kind: audit.EventPhoneForwarded, Subject: card.Subject, Host: q.card.Where,
				Extra: b.tag(map[string]string{"device_id": id, "kind": card.Kind, "id": q.id})})
		}
	}
	return acted
}

// handle verifies one answer and acts on it. Each (request_id, nonce)
// is used once: the forward is dropped or marked spent either way.
func (b *phoneBridge) handle(k string, f *phoneForward, d phone.Decision) bool {
	note := func(result string) {
		b.last = fmt.Sprintf("%s %s → phone %s at %s", f.card.Kind, f.card.Subject, result, b.now().Format("15:04:05"))
		audit.Append(b.paths, audit.Event{Kind: audit.EventPhoneDecision, Subject: f.card.Subject, Host: f.q.card.Where,
			Extra: b.tag(map[string]string{"device_id": f.deviceID, "method": d.Method, "result": result, "id": f.qid})})
	}
	result, err := checkForwarded(d, f.deviceID, f.phone, f.card)
	if err != nil {
		f.spent = true // a bad answer does not get a second card
		note(result)
		return false
	}
	// Pull first: the Mac may have answered while the phone decided.
	elsewhere := func() bool {
		if b.recheck == nil || b.recheck(f.qid) {
			return false
		}
		delete(b.fwd, k)
		b.settled[f.qid] = true
		note("answered elsewhere")
		return true
	}
	if elsewhere() {
		return true
	}
	switch d.Decision {
	case phone.Approve:
		file, err := writeDecisionFile(d)
		if err != nil {
			delete(b.fwd, k)
			note("approve failed: " + err.Error())
			return false
		}
		err = b.run(f.q.deviceArgs(d.Choice, file), "")
		os.Remove(file)
		if err != nil {
			if elsewhere() {
				return true
			}
			// A transient failure: a fresh card (new nonce) goes out next tick.
			delete(b.fwd, k)
			note("approve failed: " + err.Error())
			return false
		}
		note("approved " + d.Choice)
	case phone.Deny:
		if err := b.run(f.q.rejectArgs, ""); err != nil {
			if elsewhere() {
				return true
			}
			delete(b.fwd, k)
			note("reject failed: " + err.Error())
			return false
		}
		note("denied")
	}
	delete(b.fwd, k)
	b.settled[f.qid] = true
	return true
}

// forwardsTo says whether p takes this admin's cards.
func (b *phoneBridge) forwardsTo(p vault.Phone, adminPub []byte) bool {
	if p.PairedBy == "" {
		return !b.strict
	}
	return strings.EqualFold(p.PairedBy, hex.EncodeToString(adminPub))
}

// tag adds via= to an audit event's extra fields.
func (b *phoneBridge) tag(m map[string]string) map[string]string {
	if b.via != "" {
		m["via"] = b.via
	}
	return m
}

// drop forgets a forward and, unless the relay already dropped it,
// cancels the item (best effort).
func (b *phoneBridge) drop(ctx context.Context, k string, f *phoneForward) {
	delete(b.fwd, k)
	if f.gone {
		return
	}
	_ = phone.NewRelay(f.phone.RelayURL).DeleteItem(ctx, f.itemID, f.phone.InboxToken)
}

// reachable is how many phones the last sync could forward to (strict).
func (b *phoneBridge) reachable() int { return int(b.eligible.Load()) }

// status is the last phone outcome, for `dop admin status`.
func (b *phoneBridge) status() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.last
}

// writeDecisionFile puts a decision in a 0600 temp file for approve-remote.
func writeDecisionFile(d phone.Decision) (string, error) {
	f, err := os.CreateTemp("", "dop-device-decision-*.json")
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	if err := json.NewEncoder(f).Encode(d); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
