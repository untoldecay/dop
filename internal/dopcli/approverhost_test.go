package dopcli

import (
	"context"
	"encoding/hex"
	"errors"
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
	"github.com/fray/dop/internal/remoteuse"
	"github.com/fray/dop/internal/vault"
)

// newHostRig is the phone rig in approver host mode: phone-only, strict
// paired_by, via=approver-host, recheck through the rig's pull.
func newHostRig(t *testing.T, nPhones int) (*phoneRig, string) {
	r := newPhoneRig(t, nPhones)
	s, err := r.w.phone.signer()
	if err != nil {
		t.Fatal(err)
	}
	me := hex.EncodeToString(s.pub)
	for id, p := range r.phones {
		p.PairedBy = me
		r.phones[id] = p
	}
	r.w.phoneOnly = true
	r.w.prompt = func(context.Context, approvalcard.Card, bool) (approvalprompt.Result, error) {
		t.Fatal("an approver host never opens a dialog")
		return approvalprompt.Result{}, nil
	}
	r.w.phone.strict = true
	r.w.phone.via = approverHostVia
	r.w.phone.recheck = func(id string) bool { r.w.pull(); return r.w.open(id) }
	return r, me
}

func TestHostForwardsOnlyToItsOwnPhones(t *testing.T) {
	r, _ := newHostRig(t, 3)
	a, b, c := r.devs[0], r.devs[1], r.devs[2]
	pb := r.phones[b.DeviceID()]
	pb.PairedBy = "" // legacy record: unknown pairing admin
	r.phones[b.DeviceID()] = pb
	pc := r.phones[c.DeviceID()]
	pc.PairedBy = strings.Repeat("ab", 32) // the Mac's pairing
	r.phones[c.DeviceID()] = pc
	r.request("aaaa0001")
	r.w.tick()
	if r.relay.Posts[a.DeviceID()] != 1 || r.relay.Posts[b.DeviceID()] != 0 || r.relay.Posts[c.DeviceID()] != 0 {
		t.Fatalf("posts %v", r.relay.Posts)
	}
	if n := r.w.phone.reachable(); n != 1 {
		t.Fatalf("reachable %d", n)
	}
}

func TestHostApprovesViaDeviceDecision(t *testing.T) {
	r, _ := newHostRig(t, 1)
	p := r.devs[0]
	r.request("aaaa0002")
	r.w.tick()
	items, cards := r.inbox(p)
	if len(items) != 1 {
		t.Fatalf("items %d", len(items))
	}
	_ = r.client.PostDecision(p, items[0].ItemID, p.Decide(cards[0], phone.Approve, "30m", time.Now()))
	r.w.tick()
	if len(r.ran) != 1 {
		t.Fatalf("ran %v", r.ran)
	}
	got := strings.Join(r.ran[0], " ")
	if !strings.HasPrefix(got, "approve-remote --use aaaa0002 --lease 30m --device-decision ") || strings.Contains(got, "passphrase") {
		t.Fatalf("args %q", got)
	}
	if !phoneCommand(r.ran[0]) {
		t.Fatal("the host would refuse its own approve command")
	}
}

func TestHostDenyRejects(t *testing.T) {
	r, _ := newHostRig(t, 1)
	p := r.devs[0]
	r.request("aaaa0003")
	r.w.tick()
	items, cards := r.inbox(p)
	_ = r.client.PostDecision(p, items[0].ItemID, p.Decide(cards[0], phone.Deny, "", time.Now()))
	r.w.tick()
	if len(r.ran) != 1 || strings.Join(r.ran[0], " ") != "approve-remote --use aaaa0003 --reject" || !phoneCommand(r.ran[0]) {
		t.Fatalf("ran %v", r.ran)
	}
}

// The Mac answered while the phone decided: the host's pull before
// acting shows it, so nothing runs and no card goes out again.
func TestHostAnsweredElsewhereAfterPull(t *testing.T) {
	r, _ := newHostRig(t, 1)
	p := r.devs[0]
	r.request("aaaa0004")
	r.w.tick()
	items, cards := r.inbox(p)
	_ = r.client.PostDecision(p, items[0].ItemID, p.Decide(cards[0], phone.Approve, "10m", time.Now()))
	// The next pull brings the Mac's lease.
	r.w.pull = func() {
		_ = remoteuse.WriteLease(r.paths, remoteuse.Lease{RequestID: "aaaa0004", LeaseSubject: "x", ExpiresAt: time.Now().Add(time.Hour)})
	}
	r.w.tick()
	r.w.tick()
	if len(r.ran) != 0 {
		t.Fatalf("approved a question the Mac answered: %v", r.ran)
	}
	if r.relay.Posts[p.DeviceID()] != 1 {
		t.Fatalf("re-forwarded: %d posts", r.relay.Posts[p.DeviceID()])
	}
}

// A stale clone: the approve fails because the request was answered
// upstream; the pull after the failure shows it — no fresh card.
func TestHostFailedApproveAnsweredElsewhereNoReforward(t *testing.T) {
	r, _ := newHostRig(t, 1)
	p := r.devs[0]
	r.request("aaaa0005")
	r.w.tick()
	items, cards := r.inbox(p)
	_ = r.client.PostDecision(p, items[0].ItemID, p.Decide(cards[0], phone.Approve, "10m", time.Now()))
	pulls := 0
	r.w.pull = func() {
		pulls++
		if pulls >= 3 { // the tick's pull, the recheck, then the post-failure pull
			_ = remoteuse.WriteLease(r.paths, remoteuse.Lease{RequestID: "aaaa0005", LeaseSubject: "x", ExpiresAt: time.Now().Add(time.Hour)})
		}
	}
	r.runErr = errors.New("request aaaa0005 is already answered")
	// Keep the request on disk: the failing run did not consume it.
	r.w.run = func(args []string, stdin string) error { r.ran = append(r.ran, args); return r.runErr }
	r.w.phone.run = r.w.run
	r.w.tick()
	r.w.tick()
	if len(r.ran) != 1 || r.relay.Posts[p.DeviceID()] != 1 {
		t.Fatalf("ran %d, posts %d", len(r.ran), r.relay.Posts[p.DeviceID()])
	}
}

func TestPhoneCommandAllowList(t *testing.T) {
	for _, tc := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"approve-remote", "--use", "x", "--lease", "10m", "--device-decision", "/tmp/f"}, true},
		{[]string{"approve-remote", "--subject", "s", "--device-decision", "/tmp/f"}, true},
		{[]string{"approve-remote", "--use", "x", "--reject"}, true},
		{[]string{"approve-remote", "--use", "x", "--lease", "10m", "--passphrase-stdin"}, false},
		{[]string{"approve-remote", "--use", "x"}, false},
		{[]string{"approve-remote", "--use", "x", "--reject", "--device-decision", "f"}, false},
		{[]string{"token", "issue", "--device-decision", "f"}, false},
		{nil, false},
	} {
		if got := phoneCommand(tc.args); got != tc.ok {
			t.Errorf("%v: %v", tc.args, got)
		}
	}
	run := ticketedRun(func(time.Duration) string { t.Fatal("ticket issued for a refused command"); return "" }, func(string) {})
	if err := run([]string{"token", "issue"}, ""); err == nil {
		t.Fatal("ran token issue")
	}
}

func TestReadPassphraseFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "pass")
	if err := os.WriteFile(f, []byte("correct horse\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPassphraseFile(f); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("0644 accepted: %v", err)
	}
	os.Chmod(f, 0o640)
	if _, err := readPassphraseFile(f); err == nil {
		t.Fatal("0640 accepted")
	}
	os.Chmod(f, 0o600)
	got, err := readPassphraseFile(f)
	if err != nil || got != "correct horse" {
		t.Fatalf("%q %v", got, err)
	}
	os.Chmod(f, 0o400)
	if _, err := readPassphraseFile(f); err != nil {
		t.Fatalf("0400 refused: %v", err)
	}
	link := filepath.Join(dir, "link")
	os.Symlink(f, link)
	if _, err := readPassphraseFile(link); err == nil {
		t.Fatal("symlink accepted")
	}
	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, []byte("\n"), 0o600)
	if _, err := readPassphraseFile(empty); err == nil {
		t.Fatal("empty accepted")
	}
	if _, err := readPassphraseFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing accepted")
	}
}

// A host session refuses the CLI (token issue, phone pair, … all go
// through requireAdminSession) unless the caller holds a ticket.
func TestApproverHostGuard(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "dopah")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	paths := &config.Paths{Root: root, KeysDir: filepath.Join(root, "keys"), Vault: filepath.Join(root, "vault")}
	k, _ := admin.Generate()
	s, err := admin.StartSession(admin.SessionOpts{Keys: k, Paths: paths, SockPath: admin.SockPath(paths), HostMode: true,
		IdleTTL: admin.NoExpiry, AbsTTL: admin.NoExpiry})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown()
	admin.SetProcessTicket("")
	defer admin.SetProcessTicket("")
	if _, err := requireAdminSession(paths); err == nil || !strings.Contains(err.Error(), "approver host") {
		t.Fatalf("token issue would get the session: %v", err)
	}
	if !onApproverHost(paths) {
		t.Fatal("not seen as an approver host")
	}
	// The daemon refuses too, whatever the CLI does.
	if _, err := admin.NewClient(admin.SockPath(paths)).DecryptVault(filepath.Join(root, "vault.yaml")); err == nil ||
		!strings.Contains(err.Error(), admin.ErrHostOnly) {
		t.Fatalf("decrypt without ticket: %v", err)
	}
	tk := s.IssueTicket(time.Minute)
	admin.SetProcessTicket(tk)
	if _, err := requireAdminSession(paths); err != nil {
		t.Fatalf("ticket holder refused: %v", err)
	}
	if _, err := admin.NewClient(admin.SockPath(paths)).Sign([]byte("x")); err != nil {
		t.Fatalf("sign with ticket: %v", err)
	}
}

func TestCheckHostPhone(t *testing.T) {
	me := strings.Repeat("cd", 32)
	v := &vault.Vault{Phones: map[string]vault.Phone{
		"mine":   {Name: "a", PairedBy: strings.ToUpper(me)},
		"mac":    {Name: "b", PairedBy: strings.Repeat("ab", 32)},
		"legacy": {Name: "c"},
	}}
	if err := checkHostPhone(v, "mine", me); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"mac", "legacy", "gone"} {
		if err := checkHostPhone(v, id, me); err == nil {
			t.Fatalf("%s accepted", id)
		}
	}
	via := hostVia(true, map[string]string{"via": "phone", "device_id": "mine"})
	if via["via"] != approverHostVia || via["decided_by"] != "phone" {
		t.Fatalf("via %v", via)
	}
	if v := hostVia(false, map[string]string{"via": "phone"}); v["via"] != "phone" {
		t.Fatalf("mac via %v", v)
	}
}

func TestHostHealthHasNoSecrets(t *testing.T) {
	h := &hostHealth{state: "setup", reason: "no admin key yet", sock: "/nonexistent/admin.sock", interval: time.Second}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"state":"setup"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	h.set("running", "")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 503 || !strings.Contains(rec.Body.String(), `"session_unlocked":false`) {
		t.Fatalf("locked session must be unhealthy: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/anything", nil))
	if rec.Code != 404 {
		t.Fatalf("other paths: %d", rec.Code)
	}
}
