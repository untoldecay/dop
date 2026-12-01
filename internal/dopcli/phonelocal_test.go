package dopcli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fray/dop/internal/admin"
	"github.com/fray/dop/internal/approvalcard"
	"github.com/fray/dop/internal/approvalprompt"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/phone"
	"github.com/fray/dop/internal/phone/phonetest"
	"github.com/fray/dop/internal/vault"
)

// localRig is a session daemon in the test process (its socket under
// /tmp), a stub dialog, the in-memory relay and software phones.
type localRig struct {
	t      *testing.T
	relay  *phonetest.Relay
	client phonetest.Client
	devs   []*phonetest.Phone
	phones map[string]vault.Phone
	sess   *admin.Session
	admin  *admin.Client
	paths  *config.Paths
	lp     *localPhones
	wait   time.Duration // how long questions stay open for the phones
	// the stub dialog: it blocks until answer gets a result or the
	// daemon closes it (closed then gets the ctx error).
	answer chan approvalprompt.Result
	asked  chan approvalcard.Card
	closed chan struct{}
}

func newLocalRig(t *testing.T, nPhones int) *localRig {
	t.Helper()
	r := &localRig{t: t, relay: phonetest.NewRelay(), phones: map[string]vault.Phone{},
		answer: make(chan approvalprompt.Result, 1), asked: make(chan approvalcard.Card, 4), closed: make(chan struct{}, 4)}
	srv := httptest.NewServer(r.relay)
	t.Cleanup(srv.Close)
	r.client = phonetest.Client{Base: srv.URL}
	adminPub, adminPriv, _ := ed25519.GenerateKey(rand.Reader)
	for i := 0; i < nPhones; i++ {
		p := phonetest.NewPhone("phone" + string(rune('A'+i)))
		if err := r.client.Register(p); err != nil {
			t.Fatal(err)
		}
		p.Trusted = [][]byte{adminPub}
		r.devs = append(r.devs, p)
		r.phones[p.DeviceID()] = vault.Phone{Name: p.Name, SigningPub: base64.StdEncoding.EncodeToString(p.SigningPub()),
			AgreementPub: base64.StdEncoding.EncodeToString(p.AgreementPub()), RelayURL: srv.URL, InboxToken: p.InboxToken}
	}
	dir, err := os.MkdirTemp("/tmp", "dop-lp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	paths := &config.Paths{Root: dir, KeysDir: filepath.Join(dir, "k"), Vault: filepath.Join(dir, "v"), Logs: filepath.Join(dir, "l")}
	r.paths = paths
	keys, err := admin.Generate()
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "s")
	r.sess, err = admin.StartSession(admin.SessionOpts{Keys: keys, Paths: paths, SockPath: sock,
		Prompt: func(ctx context.Context, q approvalprompt.Question) (approvalprompt.Result, error) {
			r.asked <- q.Card
			select {
			case res := <-r.answer:
				return res, nil
			case <-ctx.Done():
				r.closed <- struct{}{}
				return approvalprompt.Result{}, approvalprompt.ErrClosed
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.sess.Shutdown)
	r.admin = admin.NewClient(sock)
	lp := &localPhones{paths: paths, label: "test-mac", poll: 20 * time.Millisecond, now: time.Now,
		phones: func() map[string]vault.Phone { return r.phones },
		signer: func() (*cardSigner, error) {
			return &cardSigner{pub: adminPub, sign: func(m []byte) ([]byte, error) { return ed25519.Sign(adminPriv, m), nil }}, nil
		}}
	r.lp = lp
	r.sess.SetPhones(admin.PhoneForwarder{Ask: lp.ask, Paired: lp.paired, Wait: func() time.Duration { return r.wait }})
	return r
}

type popupOut struct {
	resp admin.ApprovalPopupResp
	err  error
}

// ask sends the popup RPC the way `dop use` does, in the background.
func (r *localRig) ask(kind string) chan popupOut {
	out := make(chan popupOut, 1)
	go func() {
		card := approvalcard.Card{Kind: approvalcard.KindOf(kind), Subject: "cam-shell", Who: "dop use <subject>", Where: "harness session"}
		resp, err := r.admin.AskApproval(admin.ApprovalPopupReq{Kind: kind, Subject: "cam-shell", PromptText: "approve?",
			TimeoutMs: 10000, Card: &card})
		out <- popupOut{resp, err}
	}()
	return out
}

// card waits for the forwarded card in p's inbox.
func (r *localRig) card(p *phonetest.Phone) (phonetest.Item, phone.Card) {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		items, cards, err := r.client.Inbox(p)
		if err != nil {
			r.t.Fatal(err)
		}
		if len(items) > 0 {
			return items[0], cards[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.t.Fatalf("no card reached %s", p.Name)
	return phonetest.Item{}, phone.Card{}
}

func (r *localRig) result(out chan popupOut) admin.ApprovalPopupResp {
	r.t.Helper()
	select {
	case o := <-out:
		if o.err != nil {
			r.t.Fatal(o.err)
		}
		return o.resp
	case <-time.After(10 * time.Second):
		r.t.Fatal("the popup never returned")
	}
	return admin.ApprovalPopupResp{}
}

// waitInboxEmpty: every card was taken back from the relay.
func (r *localRig) waitInboxEmpty(p *phonetest.Phone) {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		items, _, err := r.client.Inbox(p)
		if err == nil && len(items) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.t.Fatalf("%s still has a card", p.Name)
}

func (r *localRig) waitClosed() {
	r.t.Helper()
	select {
	case <-r.closed:
	case <-time.After(5 * time.Second):
		r.t.Fatal("the dialog was not closed")
	}
}

func TestLocalPhoneApproves(t *testing.T) {
	r := newLocalRig(t, 2)
	out := r.ask("print_use")
	a, b := r.devs[0], r.devs[1]
	item, c := r.card(a)
	_, cb := r.card(b)
	if c.Kind != "print-bearer" || c.Risk != "red" || c.Subject != "cam-shell" || len(c.Options) != 0 ||
		c.Vault != "test-mac" || c.Who != "dop use <subject>" || c.Where != "harness session" || c.RequestID[:6] != "local:" {
		t.Fatalf("card %+v", c)
	}
	if c.Nonce == cb.Nonce {
		t.Fatal("each forward needs its own nonce")
	}
	exp, _ := phone.ParseTime(c.ExpiresAt)
	if left := time.Until(exp); left <= 0 || left > 11*time.Second {
		t.Fatalf("card expires in %v, want with the dialog (10s)", left)
	}
	if err := r.client.PostDecision(a, item.ItemID, a.Decide(c, phone.Approve, "", time.Now())); err != nil {
		t.Fatal(err)
	}
	resp := r.result(out)
	if resp.Decision != "approved" || resp.Via != "phone" || resp.DeviceID != a.DeviceID() {
		t.Fatalf("resp %+v", resp)
	}
	r.waitClosed()
	r.waitInboxEmpty(b) // the other phone's card is taken back
}

func TestLocalPhoneDenies(t *testing.T) {
	r := newLocalRig(t, 1)
	out := r.ask("claim")
	p := r.devs[0]
	item, c := r.card(p)
	if c.Kind != "claim" || c.Risk != "routine" {
		t.Fatalf("card %+v", c)
	}
	_ = r.client.PostDecision(p, item.ItemID, p.Decide(c, phone.Deny, "", time.Now()))
	resp := r.result(out)
	if resp.Decision != "denied" || resp.Via != "phone" {
		t.Fatalf("resp %+v", resp)
	}
	r.waitClosed()
}

func TestLocalWindowFirstDeletesItem(t *testing.T) {
	r := newLocalRig(t, 1)
	out := r.ask("print_use")
	p := r.devs[0]
	item, _ := r.card(p)
	<-r.asked
	r.answer <- approvalprompt.Result{Denied: true}
	resp := r.result(out)
	if resp.Decision != "denied" || resp.Via != "" {
		t.Fatalf("resp %+v", resp)
	}
	r.waitInboxEmpty(p)
	if r.relay.Deleted[item.ItemID] != 1 {
		t.Fatalf("deleted %v", r.relay.Deleted)
	}
}

func TestLocalBadDecisionsIgnored(t *testing.T) {
	r := newLocalRig(t, 3)
	out := r.ask("print_use")
	nonce, sig, late := r.devs[0], r.devs[1], r.devs[2]

	// A nonce this Mac never sent.
	item, c := r.card(nonce)
	c2 := c
	c2.Nonce = phone.NewNonce()
	_ = r.client.PostDecision(nonce, item.ItemID, nonce.Decide(c2, phone.Approve, "", time.Now()))

	// Signed by a key that isn't the paired one.
	item, c = r.card(sig)
	d := phonetest.NewPhone("evil").Decide(c, phone.Approve, "", time.Now())
	d.DeviceID = sig.DeviceID()
	_ = r.client.PostDecision(sig, item.ItemID, d)

	// Decided long after the card expired.
	item, c = r.card(late)
	_ = r.client.PostDecision(late, item.ItemID, late.Decide(c, phone.Approve, "", time.Now().Add(time.Hour)))

	select {
	case o := <-out:
		t.Fatalf("a bad phone answer decided: %+v %v", o.resp, o.err)
	case <-time.After(300 * time.Millisecond):
	}
	// The dialog still decides.
	<-r.asked
	r.answer <- approvalprompt.Result{Timeout: true}
	resp := r.result(out)
	if resp.Decision != "timeout" || resp.Via != "" {
		t.Fatalf("resp %+v", resp)
	}
	log, _ := os.ReadFile(filepath.Join(r.paths.Logs, "audit.jsonl"))
	for _, want := range []string{"nonce does not match", "signature does not verify", "after the question expired"} {
		if !strings.Contains(string(log), want) {
			t.Errorf("audit lacks a refusal %q:\n%s", want, log)
		}
	}
}

func TestLocalNoPhonesUnchanged(t *testing.T) {
	r := newLocalRig(t, 0)
	out := r.ask("print_use")
	<-r.asked
	r.answer <- approvalprompt.Result{Denied: true}
	if resp := r.result(out); resp.Decision != "denied" || resp.Via != "" {
		t.Fatalf("resp %+v", resp)
	}
	t.Setenv("DOP_NO_POPUP", "1")
	if resp := r.result(r.ask("print_use")); resp.Decision != "unsupported" {
		t.Fatalf("no dialog, no phone: %+v", resp)
	}
}

func TestLocalPhoneOffAndWindowOnlyKinds(t *testing.T) {
	r := newLocalRig(t, 1)
	for _, kind := range []string{"print_env", "print_issue", "print_claim"} {
		out := r.ask(kind)
		<-r.asked
		r.answer <- approvalprompt.Result{Denied: true}
		r.result(out)
	}
	t.Setenv("DOP_NO_PHONE", "1")
	out := r.ask("print_use")
	<-r.asked
	r.answer <- approvalprompt.Result{Denied: true}
	r.result(out)
	if len(r.relay.Posts) != 0 {
		t.Fatalf("forwarded %v", r.relay.Posts)
	}
}

func TestLocalPhoneWithoutDialog(t *testing.T) {
	t.Setenv("DOP_NO_POPUP", "1")
	r := newLocalRig(t, 1)
	out := r.ask("print_use")
	p := r.devs[0]
	item, c := r.card(p)
	_ = r.client.PostDecision(p, item.ItemID, p.Decide(c, phone.Approve, "", time.Now()))
	if resp := r.result(out); resp.Decision != "approved" || resp.Via != "phone" {
		t.Fatalf("resp %+v", resp)
	}
	select {
	case <-r.asked:
		t.Fatal("DOP_NO_POPUP=1 opened the dialog")
	default:
	}
}

func TestLocalDialogTimeoutPhoneLater(t *testing.T) {
	r := newLocalRig(t, 1)
	r.wait = 20 * time.Second
	if w := r.admin.PhoneWait("print_use", 10*time.Second); w != 20*time.Second {
		t.Fatalf("PhoneWait %v", w)
	}
	out := r.ask("print_use")
	p := r.devs[0]
	item, c := r.card(p)
	exp, _ := phone.ParseTime(c.ExpiresAt)
	if left := time.Until(exp); left < 15*time.Second || left > 21*time.Second {
		t.Fatalf("card expires in %v, want the phone window (20s)", left)
	}
	<-r.asked
	r.answer <- approvalprompt.Result{Timeout: true} // nobody at the Mac
	select {
	case o := <-out:
		t.Fatalf("the dialog's timeout decided while a phone card was open: %+v", o.resp)
	case <-time.After(300 * time.Millisecond):
	}
	_ = r.client.PostDecision(p, item.ItemID, p.Decide(c, phone.Approve, "", time.Now()))
	if resp := r.result(out); resp.Decision != "approved" || resp.Via != "phone" {
		t.Fatalf("resp %+v", resp)
	}
}

func TestLocalPhoneWindowEnds(t *testing.T) {
	r := newLocalRig(t, 1)
	r.wait = 800 * time.Millisecond
	start := time.Now()
	out := r.ask("print_use")
	p := r.devs[0]
	r.card(p)
	<-r.asked
	r.answer <- approvalprompt.Result{Timeout: true}
	resp := r.result(out)
	if resp.Decision != "timeout" || resp.Via != "" {
		t.Fatalf("resp %+v", resp)
	}
	if el := time.Since(start); el < 700*time.Millisecond {
		t.Fatalf("returned after %v, before the phone window ended", el)
	}
	r.waitInboxEmpty(p)
}

func TestLocalNoPhoneTimingUnchanged(t *testing.T) {
	r := newLocalRig(t, 0)
	r.wait = time.Hour
	if w := r.admin.PhoneWait("print_use", 10*time.Second); w != 0 {
		t.Fatalf("PhoneWait with no phone %v", w)
	}
	start := time.Now()
	out := r.ask("print_use")
	<-r.asked
	r.answer <- approvalprompt.Result{Timeout: true}
	if resp := r.result(out); resp.Decision != "timeout" {
		t.Fatalf("resp %+v", resp)
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("no phone, yet the timeout came after %v", el)
	}
}

func TestLocalPhoneWaitOnlyEligible(t *testing.T) {
	r := newLocalRig(t, 1)
	r.wait = time.Minute
	if w := r.admin.PhoneWait("print_env", 10*time.Second); w != 0 {
		t.Fatalf("print_env PhoneWait %v", w)
	}
	r.wait = 0
	if w := r.admin.PhoneWait("claim", 10*time.Second); w != 10*time.Second {
		t.Fatalf("no extra wait: PhoneWait %v, want the dialog's", w)
	}
	t.Setenv("DOP_NO_PHONE", "1")
	r.lp.cacheFor = 0
	if w := r.admin.PhoneWait("claim", 10*time.Second); w != 0 {
		t.Fatalf("DOP_NO_PHONE PhoneWait %v", w)
	}
}
