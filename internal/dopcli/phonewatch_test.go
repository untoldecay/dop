package dopcli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fray/dop/internal/approvalcard"
	"github.com/fray/dop/internal/approvalprompt"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/phone"
	"github.com/fray/dop/internal/phone/phonetest"
	"github.com/fray/dop/internal/remoteuse"
	"github.com/fray/dop/internal/vault"
)

type phoneRig struct {
	t      *testing.T
	paths  *config.Paths
	relay  *phonetest.Relay
	client phonetest.Client
	phones map[string]vault.Phone
	devs   []*phonetest.Phone
	w      *approvalWatcher
	ran    [][]string
	files  []string // decision file contents seen by run
	runErr error
}

func newPhoneRig(t *testing.T, nPhones int) *phoneRig {
	t.Helper()
	r := &phoneRig{t: t, paths: &config.Paths{Vault: t.TempDir()}, relay: phonetest.NewRelay(), phones: map[string]vault.Phone{}}
	srv := httptest.NewServer(r.relay)
	t.Cleanup(srv.Close)
	r.client = phonetest.Client{Base: srv.URL}
	for i := 0; i < nPhones; i++ {
		p := phonetest.NewPhone("phone" + string(rune('A'+i)))
		if err := r.client.Register(p); err != nil {
			t.Fatal(err)
		}
		r.devs = append(r.devs, p)
		r.phones[p.DeviceID()] = vault.Phone{Name: p.Name, SigningPub: base64.StdEncoding.EncodeToString(p.SigningPub()),
			AgreementPub: base64.StdEncoding.EncodeToString(p.AgreementPub()), RelayURL: srv.URL, InboxToken: p.InboxToken}
	}
	r.w = &approvalWatcher{paths: r.paths, seen: map[string]bool{}, pull: func() {}, reask: time.Hour}
	r.w.prompt = func(context.Context, approvalcard.Card, bool) (approvalprompt.Result, error) {
		return approvalprompt.Result{}, errors.New("no GUI in tests")
	}
	r.w.run = func(args []string, stdin string) error {
		r.ran = append(r.ran, args)
		for i, a := range args {
			if a == "--device-decision" {
				fi, err := os.Stat(args[i+1])
				if err != nil || fi.Mode().Perm() != 0o600 {
					t.Fatalf("decision file %v mode %v", err, fi)
				}
				b, _ := os.ReadFile(args[i+1])
				r.files = append(r.files, string(b))
			}
		}
		if r.runErr != nil {
			return r.runErr
		}
		// The approve / reject consumed the request.
		for i, a := range args {
			if a == "--use" {
				_ = remoteuse.Delete(r.paths, args[i+1])
			}
		}
		return nil
	}
	adminPub, adminPriv, _ := ed25519.GenerateKey(rand.Reader)
	for _, p := range r.devs {
		p.Trusted = [][]byte{adminPub}
	}
	r.w.phone = &phoneBridge{paths: r.paths, label: "test-mac", run: r.w.run, phones: func() map[string]vault.Phone { return r.phones },
		signer: func() (*cardSigner, error) {
			return &cardSigner{pub: adminPub, sign: func(m []byte) ([]byte, error) { return ed25519.Sign(adminPriv, m), nil }}, nil
		}}
	return r
}

func (r *phoneRig) request(id string) {
	r.t.Helper()
	if err := remoteuse.WriteRequest(r.paths, remoteuse.Request{RequestID: id, Subject: "cam-shell", Host: "vps", AgentName: "buzz",
		Recipient: "age1x", RequestedAt: time.Now(), ExpiresAt: time.Now().Add(remoteuse.TTL), Nonce: "n"}); err != nil {
		r.t.Fatal(err)
	}
}

// inbox returns the phone's open items and their opened cards.
func (r *phoneRig) inbox(p *phonetest.Phone) ([]phonetest.Item, []phone.Card) {
	r.t.Helper()
	items, cards, err := r.client.Inbox(p)
	if err != nil {
		r.t.Fatal(err)
	}
	return items, cards
}

func TestPhoneForwardApprove(t *testing.T) {
	r := newPhoneRig(t, 2)
	r.request("aaaa1111")
	r.w.tick()
	r.w.tick() // forwarded once, not twice
	a, b := r.devs[0], r.devs[1]
	items, cards := r.inbox(a)
	if len(items) != 1 || r.relay.Posts[a.DeviceID()] != 1 || r.relay.Posts[b.DeviceID()] != 1 {
		t.Fatalf("want one card per phone, got %d items, posts %v", len(items), r.relay.Posts)
	}
	c := cards[0]
	if c.RequestID != "lease:aaaa1111" || c.Kind != "lease" || c.Title != "Lease request" || c.Risk != "routine" ||
		strings.Join(c.Options, ",") != "10m,30m,1h" || c.Default != "10m" || c.Vault != "test-mac" || c.Subject != "cam-shell" {
		t.Fatalf("card %+v", c)
	}
	_, bcards := r.inbox(b)
	if bcards[0].Nonce == c.Nonce {
		t.Fatal("each forward needs its own nonce")
	}
	if err := r.client.PostDecision(a, items[0].ItemID, a.Decide(c, phone.Approve, "30m", time.Now())); err != nil {
		t.Fatal(err)
	}
	r.w.tick()
	if len(r.ran) != 1 {
		t.Fatalf("ran %v", r.ran)
	}
	got := strings.Join(r.ran[0], " ")
	if !strings.HasPrefix(got, "approve-remote --use aaaa1111 --lease 30m --device-decision ") || strings.Contains(got, "passphrase") {
		t.Fatalf("args %q", got)
	}
	var d phone.Decision
	if err := json.Unmarshal([]byte(r.files[0]), &d); err != nil || d.Choice != "30m" || d.DeviceID != a.DeviceID() {
		t.Fatalf("decision file %q %v", r.files[0], err)
	}
	if _, err := os.Stat(r.ran[0][len(r.ran[0])-1]); !os.IsNotExist(err) {
		t.Fatal("decision file left behind")
	}
	// The other phone's card is taken back.
	bitems, _ := r.inbox(b)
	if len(bitems) != 0 || len(r.relay.Deleted) != 1 {
		t.Fatalf("other phone still has %d items; deleted %v", len(bitems), r.relay.Deleted)
	}
}

func TestPhoneDenyRejects(t *testing.T) {
	r := newPhoneRig(t, 1)
	r.request("bbbb2222")
	r.w.tick()
	p := r.devs[0]
	items, cards := r.inbox(p)
	_ = r.client.PostDecision(p, items[0].ItemID, p.Decide(cards[0], phone.Deny, "", time.Now()))
	r.w.tick()
	if len(r.ran) != 1 || strings.Join(r.ran[0], " ") != "approve-remote --use bbbb2222 --reject" {
		t.Fatalf("ran %v", r.ran)
	}
}

func TestPhoneAnsweredElsewhereDeletesItem(t *testing.T) {
	r := newPhoneRig(t, 1)
	r.request("cccc3333")
	r.w.tick()
	items, _ := r.inbox(r.devs[0])
	if len(items) != 1 {
		t.Fatalf("items %d", len(items))
	}
	// The TUI / passphrase path answered it.
	if err := remoteuse.WriteLease(r.paths, remoteuse.Lease{RequestID: "cccc3333", LeaseSubject: "x", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	r.w.tick()
	if r.relay.Deleted[items[0].ItemID] != 1 || len(r.ran) != 0 {
		t.Fatalf("deleted %v ran %v", r.relay.Deleted, r.ran)
	}
}

func TestPhoneBadDecisionsRefused(t *testing.T) {
	r := newPhoneRig(t, 1)
	r.request("dddd4444")
	r.w.tick()
	p := r.devs[0]
	items, cards := r.inbox(p)
	c := cards[0]
	c.Nonce = phone.NewNonce() // signed over a nonce this Mac never sent
	_ = r.client.PostDecision(p, items[0].ItemID, p.Decide(c, phone.Approve, "30m", time.Now()))
	r.w.tick()
	r.w.tick()
	if len(r.ran) != 0 {
		t.Fatalf("a wrong-nonce decision ran %v", r.ran)
	}
	if r.relay.Posts[p.DeviceID()] != 1 {
		t.Fatal("a refused answer must not trigger a new card")
	}
	// Another request: choice outside the options; then a decision from
	// a key that is not the paired one.
	r.request("eeee5555")
	r.w.tick()
	items, cards = r.inbox(p)
	var it phonetest.Item
	var card phone.Card
	for i := range cards {
		if cards[i].RequestID == "lease:eeee5555" {
			it, card = items[i], cards[i]
		}
	}
	_ = r.client.PostDecision(p, it.ItemID, p.Decide(card, phone.Approve, "4h", time.Now()))
	r.w.tick()
	if len(r.ran) != 0 {
		t.Fatalf("a 4h choice ran %v", r.ran)
	}
}

func TestPhoneForeignSignerRefused(t *testing.T) {
	r := newPhoneRig(t, 1)
	r.request("ffff6666")
	r.w.tick()
	p := r.devs[0]
	items, cards := r.inbox(p)
	impostor := phonetest.NewPhone("impostor")
	d := impostor.Decide(cards[0], phone.Approve, "10m", time.Now())
	d.DeviceID = p.DeviceID()
	d.Signature, _ = phone.Sign(impostor.Signing, d.Message())
	_ = r.client.PostDecision(p, items[0].ItemID, d)
	r.w.tick()
	if len(r.ran) != 0 {
		t.Fatalf("impostor ran %v", r.ran)
	}
}

func TestPhoneFailedApproveSendsFreshCard(t *testing.T) {
	r := newPhoneRig(t, 1)
	r.request("abab7777")
	r.w.tick()
	p := r.devs[0]
	items, cards := r.inbox(p)
	_ = r.client.PostDecision(p, items[0].ItemID, p.Decide(cards[0], phone.Approve, "10m", time.Now()))
	r.runErr = errors.New("daemon locked")
	r.w.tick()
	if len(r.ran) != 1 || r.relay.Posts[p.DeviceID()] != 2 {
		t.Fatalf("ran %d posts %d", len(r.ran), r.relay.Posts[p.DeviceID()])
	}
	_, again := r.inbox(p)
	if len(again) != 1 || again[0].Nonce == cards[0].Nonce {
		t.Fatal("the retry card needs a fresh nonce")
	}
}

func TestPhoneOffByEnv(t *testing.T) {
	t.Setenv("DOP_NO_PHONE", "1")
	r := newPhoneRig(t, 1)
	r.request("acac8888")
	r.w.tick()
	if len(r.relay.Posts) != 0 {
		t.Fatalf("DOP_NO_PHONE=1 still forwarded: %v", r.relay.Posts)
	}
}

// A phone answering while the native dialog is up closes the dialog
// through closeWhenAnswered.
func TestPhoneAnswerClosesDialog(t *testing.T) {
	r := newPhoneRig(t, 1)
	r.request("adad9999")
	r.w.closeEvery = 5 * time.Millisecond
	p := r.devs[0]
	var closed bool
	r.w.prompt = func(ctx context.Context, c approvalcard.Card, lease bool) (approvalprompt.Result, error) {
		items, cards := r.inbox(p) // forwarded before the dialog went up
		if len(items) != 1 {
			t.Fatalf("not forwarded before the dialog: %d", len(items))
		}
		_ = r.client.PostDecision(p, items[0].ItemID, p.Decide(cards[0], phone.Approve, "1h", time.Now()))
		select {
		case <-ctx.Done():
			closed = true
			return approvalprompt.Result{}, approvalprompt.ErrClosed
		case <-time.After(5 * time.Second):
			return approvalprompt.Result{Timeout: true}, nil
		}
	}
	r.w.tick()
	if !closed || len(r.ran) != 1 || !strings.Contains(strings.Join(r.ran[0], " "), "--lease 1h --device-decision") {
		t.Fatalf("closed=%v ran=%v", closed, r.ran)
	}
}

// A phone paired by another admin trusts that admin's key, not ours:
// no card goes to it from this Mac.
func TestPhonePairedByOtherAdminSkipped(t *testing.T) {
	r := newPhoneRig(t, 1)
	for id, p := range r.phones {
		p.PairedBy = "00" + strings.Repeat("ab", 31)
		r.phones[id] = p
	}
	r.request("aeae0000")
	r.w.tick()
	if len(r.relay.Posts) != 0 {
		t.Fatalf("forwarded to another admin's phone: %v", r.relay.Posts)
	}
}
