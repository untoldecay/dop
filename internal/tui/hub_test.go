// dop-c6l — the object hubs: menu shape, navigation, and every flow the
// old List / Remove menus reached is still one row away.

package tui

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/fray/dop/internal/admin"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/phone"
	"github.com/fray/dop/internal/phone/phonetest"
	"github.com/fray/dop/internal/userprefs"
	"github.com/fray/dop/internal/vault"
)

// hubRig is an unlocked admin install: fixture vault, one pending admin
// invite, a fake session daemon. Nothing shells out (Cmds are dropped
// unless a test runs them).
type hubRig struct {
	t     *testing.T
	paths *config.Paths
	m     *rootModel
}

func newHubRig(t *testing.T) *hubRig {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", "dophub") // short: the socket path has a 104-byte limit
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(home) })
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("DOP_HOME", "")
	t.Setenv("DOP_NO_AUTO_PULL", "1")
	t.Setenv("DOP_PHONE_RELAY", "")
	t.Setenv("DOP_PHONE_VAULT_LABEL", "hub-mac")
	paths, err := config.Resolve()
	must(t, err)
	must(t, os.MkdirAll(paths.KeysDir, 0o700))
	must(t, os.WriteFile(filepath.Join(paths.KeysDir, "admin.age.enc"), []byte("hub"), 0o600))
	must(t, os.MkdirAll(filepath.Join(paths.Vault, "pending-admin-invites"), 0o755))
	must(t, os.WriteFile(filepath.Join(paths.Vault, "vault.yaml"), []byte(walkVault), 0o600))
	must(t, os.WriteFile(filepath.Join(paths.Vault, "pending-admin-invites", "3f9a0c1d2e4b5a69.invite.json"), []byte(walkInvite), 0o644))
	walkDaemon(t, admin.SockPath(paths))
	r := &hubRig{t: t, paths: paths, m: newRootModel()}
	r.m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	return r
}

// keys presses ks on the root.
func (r *hubRig) keys(ks ...string) {
	for _, k := range ks {
		r.m.Update(walkKey(k))
	}
}

// load runs the open screen's loader inline.
func (r *hubRig) load() {
	r.t.Helper()
	l, ok := r.m.child.(interface{ load() tea.Msg })
	if !ok {
		r.t.Fatalf("child %T has no load()", r.m.child)
	}
	r.m.Update(l.load())
}

// hub opens hub k from the menu and loads it.
func (r *hubRig) hub(k string) {
	r.t.Helper()
	r.m.child, r.m.stack, r.m.inGroup = nil, nil, -1
	r.keys(k)
	r.load()
}

func (r *hubRig) view() string { return ansi.Strip(r.m.View()) }

func childIs[T any](t *testing.T, m *rootModel, what string) T {
	t.Helper()
	c, ok := m.child.(T)
	if !ok {
		t.Fatalf("%s: child is %T", what, m.child)
	}
	return c
}

func TestHubMenuRendersObjectHubs(t *testing.T) {
	r := newHubRig(t)
	out := r.view()
	for _, want := range []string{"1. Integrations", "2. Agents", "3. Devices", "4. Team", "5. Vault", "M. More"} {
		if !strings.Contains(out, want) {
			t.Errorf("menu missing %q:\n%s", want, out)
		}
	}
	for _, gone := range []string{"Add ", "Issue", "List", "Remove"} {
		if strings.Contains(out, gone) {
			t.Errorf("menu still shows %q:\n%s", gone, out)
		}
	}
	r.keys("5")
	if out := r.view(); !strings.Contains(out, "Status") || !strings.Contains(out, "Doctor") {
		t.Errorf("Vault sub-menu:\n%s", out)
	}
	r.keys("esc", "M")
	for _, want := range []string{"Settings", "Update", "Logout", "Uninstall", "Quit"} {
		if !strings.Contains(r.view(), want) {
			t.Errorf("More sub-menu missing %q", want)
		}
	}
}

func TestHubCreateRowsFirst(t *testing.T) {
	r := newHubRig(t)
	for _, c := range []struct {
		key, title string
		rows       []string
	}{
		{"1", "Integrations", []string{"› + New integration", "Services 4", "Grants 5"}},
		{"2", "Agents", []string{"› + New identity", "Active", "Revoked", "Pending"}},
		{"3", "Devices", []string{"› + Pair phone", "+ Add machine", "hub-mac", "this machine · admin cam"}},
		{"4", "Team", []string{"› + Invite member", "+ Add by key", "Members 2", "Pending 1"}},
	} {
		r.hub(c.key)
		out := r.view()
		if !strings.HasPrefix(out, c.title) {
			t.Errorf("hub %s title: %q", c.key, strings.SplitN(out, "\n", 2)[0])
		}
		for _, want := range c.rows {
			if !strings.Contains(out, want) {
				t.Errorf("hub %s missing %q:\n%s", c.key, want, out)
			}
		}
	}
	// Grants tab: New grant first.
	r.hub("1")
	r.keys("tab")
	if out := r.view(); !strings.Contains(out, "› + New grant") || !strings.Contains(out, "notion-read") {
		t.Errorf("Grants tab:\n%s", out)
	}
}

func TestHubNavigationHeadToList(t *testing.T) {
	r := newHubRig(t)
	r.hub("1")
	h := childIs[*integrationsHub](t, r.m, "integrations")
	if !h.integ.head.on() {
		t.Fatal("hub must open on its create row")
	}
	r.keys("down")
	if h.integ.head.on() || h.integ.cursor != 0 || !strings.Contains(r.view(), "› acme-internal") {
		t.Fatalf("down from the create row lands on the first integration:\n%s", r.view())
	}
	r.keys("e") // a row action works on the row
	if h.integ.mode != integModeIntEdit {
		t.Fatalf("e on a row: mode %d", h.integ.mode)
	}
	r.keys("esc", "up")
	if !h.integ.head.on() {
		t.Fatal("up from the first row goes back to the create row")
	}
	r.keys("e", "r", "m") // row actions do nothing on a create row
	if h.integ.mode != integModeList {
		t.Fatalf("row action on a create row changed mode to %d", h.integ.mode)
	}
	r.keys("esc")
	if r.m.child != nil {
		t.Fatalf("esc leaves the hub, child %T", r.m.child)
	}
}

// Every flow the old Add / Issue / List / Remove menus opened.
func TestHubEveryFormerLeafReachable(t *testing.T) {
	r := newHubRig(t)
	back := func(what string, want any) {
		t.Helper()
		r.keys("esc")
		if len(r.m.stack) != 0 || r.m.child == nil {
			t.Fatalf("%s: esc should land back on the hub, child %T stack %d", what, r.m.child, len(r.m.stack))
		}
		if _, ok := r.m.child.(interface {
			takeOpen() func(*rootModel) (tea.Model, tea.Cmd)
		}); !ok {
			t.Fatalf("%s: back on %T, not a hub", what, r.m.child)
		}
	}

	// Add › Integration, Add › Grant
	r.hub("1")
	r.keys("enter")
	childIs[*addIntegrationView](t, r.m, "New integration")
	back("New integration", nil)
	r.keys("tab", "enter")
	childIs[*addGrantView](t, r.m, "New grant")
	back("New grant", nil)

	// List › Integrations + Remove › Integration (row r), List › Grants + Remove › Grant
	r.hub("1")
	r.keys("down", "r")
	if h := childIs[*integrationsHub](t, r.m, "integrations"); h.integ.sub == nil {
		t.Fatalf("r on an integration row: no remove preview")
	} else if _, ok := h.integ.sub.(*integrationRemoveView); !ok {
		t.Fatalf("r on an integration row opened %T", h.integ.sub)
	}
	r.hub("1")
	r.keys("tab", "down", "r")
	if h := childIs[*integrationsHub](t, r.m, "grants"); h.grants.mode != grantModeConfirm {
		t.Fatalf("r on a grant row: mode %d", h.grants.mode)
	}

	// Issue, List › Bearers, Remove › Bearer (row r)
	r.hub("2")
	r.keys("enter")
	childIs[*issueView](t, r.m, "New identity")
	back("New identity", nil)
	r.hub("2")
	r.keys("down", "r")
	if v := childIs[*listView](t, r.m, "agents"); v.mode != listModeConfirm || v.pendingAction != "revoke" {
		t.Fatalf("r on a bearer row: mode %d action %q", v.mode, v.pendingAction)
	}

	// Add › Device (Add machine), Pair phone
	r.hub("3")
	r.keys("enter")
	childIs[*phonePairView](t, r.m, "Pair phone")
	back("Pair phone", nil)
	r.keys("down", "enter")
	if v := childIs[*inviteView](t, r.m, "Add machine"); v.kind != inviteKindDevice {
		t.Fatalf("Add machine opened a %q invite", v.kind)
	}
	back("Add machine", nil)

	// Add › Team member, Team member by key, List › Team, Remove › Team member (row r → checklist)
	r.hub("4")
	r.keys("enter")
	if v := childIs[*inviteView](t, r.m, "Invite member"); v.kind != inviteKindTeamMember {
		t.Fatalf("Invite member opened a %q invite", v.kind)
	}
	back("Invite member", nil)
	r.keys("down", "enter")
	childIs[*teamAddView](t, r.m, "Add by key")
	back("Add by key", nil)
	r.keys("down", "r") // cursor on alex
	rm := childIs[*teamRemoveView](t, r.m, "remove member")
	r.load()
	if rm.step != 1 || rm.names[rm.cursor] != "alex" || !strings.Contains(r.view(), "Rotate these credentials now") {
		t.Fatalf("team remove from a row must open alex's rotation checklist (step %d):\n%s", rm.step, r.view())
	}
	back("remove member", nil)
	r.keys("tab")
	if v := childIs[*teamListView](t, r.m, "team"); v.tab != teamTabPending || !strings.Contains(r.view(), "alex-laptop") {
		t.Fatalf("Team Pending tab:\n%s", r.view())
	}
}

func TestHubFlashComesBack(t *testing.T) {
	r := newHubRig(t)
	r.hub("4")
	r.keys("down", "down", "r")
	r.load()
	r.m.Update(teamRemoveResultMsg{})
	r.keys("enter")
	childIs[*teamListView](t, r.m, "team after remove")
	if !strings.Contains(r.view(), "Team member removed") {
		t.Fatalf("the removal flash shows on the hub:\n%s", r.view())
	}
}

func TestPendingBannerJumps(t *testing.T) {
	r := newHubRig(t)
	// An answered, unexpired admin invite counts as pending; a jumps to it.
	dir := filepath.Join(r.paths.Vault, "pending-admin-invites")
	inv := strings.Replace(walkInvite, "2026-10-11T09:00:00Z", time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339), 1)
	must(t, os.WriteFile(filepath.Join(dir, "3f9a0c1d2e4b5a69.invite.json"), []byte(inv), 0o644))
	r.m.refreshState()
	if r.m.teamReady != 0 {
		t.Fatalf("an invite nobody answered is not pending (teamReady %d)", r.m.teamReady)
	}
	must(t, os.WriteFile(filepath.Join(dir, "3f9a0c1d2e4b5a69.response.json"), []byte(`{"invite_id":"3f9a0c1d2e4b5a69"}`), 0o644))
	r.m.refreshState()
	if r.m.teamReady != 1 {
		t.Fatalf("teamReady %d, want 1", r.m.teamReady)
	}
	if out := r.view(); !strings.Contains(out, "1 team invite to approve, press a") {
		t.Fatalf("banner:\n%s", out)
	}
	r.keys("a")
	v := childIs[*teamListView](t, r.m, "banner jump")
	r.load()
	if v.tab != teamTabPending || v.head.on() {
		t.Fatalf("a must land on the Pending tab's first row (tab %d head %v)", v.tab, v.head.on())
	}
}

// runCmd runs cmd and feeds its messages to m until none are left;
// spinner ticks are dropped (they never end).
func runCmd(m tea.Model, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch msg := cmd().(type) {
	case nil, spinner.TickMsg:
	case tea.BatchMsg:
		for _, c := range msg {
			runCmd(m, c)
		}
	default:
		_, next := m.Update(msg)
		runCmd(m, next)
	}
}

func TestPhonePairFlow(t *testing.T) {
	relay := phonetest.NewRelay()
	srv := httptest.NewServer(relay)
	defer srv.Close()
	t.Setenv("DOP_PHONE_RELAY", "")
	paths := &config.Paths{Root: t.TempDir()}
	adminPub := bytes.Repeat([]byte{7}, 32)

	pair := func(t *testing.T) (*phonePairView, *phonetest.Phone, chan string, *string) {
		must(t, userprefs.Save(paths, userprefs.Prefs{})) // no phone_relay: the flow asks
		v := newPhonePairView(nil, paths)
		v.poll = 10 * time.Millisecond
		v.adminPub = func() ([]byte, error) { return adminPub, nil }
		var stored string
		v.store = func(stdin string) string { stored = stdin; return "" }
		v.makeAdmin = func(pass, id string) (string, string) {
			if pass != "approve-me-please" || id != v.resp.DeviceID {
				return "", "make-admin got pass " + pass + " id " + id
			}
			return "", ""
		}
		v.Update(tea.WindowSizeMsg{Width: 120, Height: 50})
		if v.step != pairStepRelay {
			t.Fatalf("no relay configured: the flow asks for it (step %d)", v.step)
		}
		v.Update(walkKey(srv.URL))
		_, cmd := v.Update(walkKey("enter"))
		// Opening the slot: run the open Cmd only (the poll ticks follow).
		for _, c := range cmd().(tea.BatchMsg) {
			if msg := c(); msg != nil {
				if _, ok := msg.(spinner.TickMsg); !ok {
					_, cmd = v.Update(msg)
				}
			}
		}
		if v.step != pairStepWait || !strings.Contains(ansi.Strip(v.View()), "▀") {
			t.Fatalf("waiting screen with a QR (step %d, err %q):\n%s", v.step, v.err, ansi.Strip(v.View()))
		}
		l, err := phonetest.ParseLink(v.sess.Link)
		if err != nil || !bytes.Equal(l.AdminPub, adminPub) || l.VaultLabel != phone.VaultLabel() {
			t.Fatalf("link: %+v %v", l, err)
		}
		ph := phonetest.NewPhone("Test iPhone")
		done := make(chan string, 1)
		go func() {
			st, err := phonetest.Client{Base: srv.URL}.Pair(ph, v.sess.Link, 5*time.Second)
			if err != nil {
				st = "error: " + err.Error()
			}
			done <- st
		}()
		for i := 0; v.step == pairStepWait && i < 300; i++ {
			msg := cmd() // the next poll
			_, cmd = v.Update(msg)
		}
		if v.step != pairStepCompare {
			t.Fatalf("the phone answered: want the compare step, got %d (%q)", v.step, v.err)
		}
		out := ansi.Strip(v.View())
		if !strings.Contains(out, ph.Fingerprint()) || !strings.Contains(out, "must match the one on the phone") {
			t.Fatalf("compare screen shows the phone's fingerprint %s:\n%s", ph.Fingerprint(), out)
		}
		return v, ph, done, &stored
	}

	t.Run("pair", func(t *testing.T) {
		v, ph, done, stored := pair(t)
		v.Update(walkKey("enter"))
		if v.err == "" || v.step != pairStepCompare {
			t.Fatal("empty passphrase must be refused")
		}
		v.Update(walkKey("approve-me-please"))
		_, cmd := v.Update(walkKey("enter"))
		runCmd(v, cmd)
		if v.step != pairStepDone {
			t.Fatalf("step %d err %q", v.step, v.err)
		}
		pass, body, _ := strings.Cut(*stored, "\n")
		var req phone.StoreRequest
		if pass != "approve-me-please" || json.Unmarshal([]byte(body), &req) != nil {
			t.Fatalf("store stdin: %q", *stored)
		}
		if _, err := req.Response.Verify(req.PairID, req.Secret); err != nil || req.Response.DeviceID != ph.DeviceID() || req.RelayURL != srv.URL {
			t.Fatalf("store request does not verify: %v %+v", err, req)
		}
		if st := <-done; st != "confirmed" {
			t.Fatalf("phone saw %q, want confirmed", st)
		}
		if out := ansi.Strip(v.View()); !strings.Contains(out, "saved as phone_relay") || !strings.Contains(out, "approves while your Mac is off") {
			t.Fatalf("done screen should say the relay was saved and the phone is an admin (dop-4rd):\n%s", out)
		}
		v.Update(walkKey("enter"))
		if !v.Done() || !strings.Contains(v.Flash(), "Paired Test iPhone") || !strings.Contains(v.Flash(), "Relay saved") {
			t.Fatalf("done %v flash %q", v.Done(), v.Flash())
		}
		// dop-c6l.6: the typed relay is the phone_relay preference now,
		// so the next pairing opens the slot without asking.
		if got := userprefs.Load(paths).PhoneRelay; got != srv.URL {
			t.Fatalf("phone_relay = %q, want %q", got, srv.URL)
		}
		if next := newPhonePairView(nil, paths); next.step != pairStepOpen || next.relay.Value() != srv.URL {
			t.Fatalf("next pairing: step %d relay %q", next.step, next.relay.Value())
		}
	})

	t.Run("prefill from a paired phone", func(t *testing.T) {
		must(t, userprefs.Save(paths, userprefs.Prefs{}))
		v := newPhonePairView(nil, paths)
		v.pairedRelay = func() string {
			return pairedPhoneRelay(map[string]vault.Phone{
				"a": {RelayURL: "https://old.example.com", PairedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
				"b": {RelayURL: "https://new.example.com/", PairedAt: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)},
				"c": {PairedAt: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)},
			})
		}
		v.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
		v.Update(v.Init()())
		out := ansi.Strip(v.View())
		if v.step != pairStepRelay || v.relay.Value() != "https://new.example.com" || !strings.Contains(out, "phone already paired") {
			t.Fatalf("relay field should hold the newest paired phone's relay: step %d %q\n%s", v.step, v.relay.Value(), out)
		}
		// A relay from the preference wins over the prefill.
		must(t, userprefs.Save(paths, userprefs.Prefs{PhoneRelay: "https://pref.example.com"}))
		if v := newPhonePairView(nil, paths); v.step != pairStepOpen || v.relay.Value() != "https://pref.example.com" || v.askedRelay {
			t.Fatalf("preference: step %d relay %q asked %v", v.step, v.relay.Value(), v.askedRelay)
		}
	})

	t.Run("refuse", func(t *testing.T) {
		v, _, done, stored := pair(t)
		_, cmd := v.Update(walkKey("esc"))
		runCmd(v, cmd)
		if !v.Done() || *stored != "" {
			t.Fatalf("esc refuses without storing (done %v, stored %q)", v.Done(), *stored)
		}
		if st := <-done; st != "rejected" {
			t.Fatalf("phone saw %q, want rejected", st)
		}
	})

	t.Run("wrong passphrase stays", func(t *testing.T) {
		v, _, done, _ := pair(t)
		v.store = func(string) string { return "dop phone pair: incorrect passphrase" }
		v.Update(walkKey("nope"))
		_, cmd := v.Update(walkKey("enter"))
		runCmd(v, cmd)
		if v.step != pairStepCompare || !strings.Contains(v.err, "incorrect passphrase") {
			t.Fatalf("a wrong passphrase keeps the compare step: %d %q", v.step, v.err)
		}
		_, cmd = v.Update(walkKey("esc"))
		runCmd(v, cmd)
		<-done
	})
}
