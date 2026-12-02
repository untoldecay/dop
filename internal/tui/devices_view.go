// Devices hub (dop-c6l.2, dop-c6l.5): Pair phone and Add machine on
// top, then the paired phones (r removes one, approval passphrase) and
// this admin's machines: this machine, the machines recorded in the
// vault under this admin (vault.Machines), and the machine invites still
// open. r on a machine with its own identity opens the team removal
// (rotation checklist); on a shared-identity machine it drops the
// record, which does not cut the machine off (the key is shared).

package tui

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/mdp/qrterminal/v3"

	"github.com/fray/dop/internal/admin"
	"github.com/fray/dop/internal/admininvite"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/phone"
	"github.com/fray/dop/internal/userprefs"
	"github.com/fray/dop/internal/vault"
)

const (
	devModeList   = 0
	devModePass   = 1 // approval passphrase to remove a phone
	devModeRun    = 2
	devModeDone   = 3
	devModeDetail = 4
	devModeForget = 5 // confirm dropping a shared-identity machine record
)

type devicesView struct {
	wiz
	client   *admin.Client
	paths    *config.Paths
	loaded   bool
	loadErr  string
	phones   map[string]vault.Phone
	ids      []string // phone ids, by name
	host     string   // this machine
	me       string   // this admin's team name
	machines map[string]vault.Machine
	mnames   []string // this admin's recorded machines, the rows after the phones
	self     string   // the record that is this machine (its own identity), if any
	admins   map[string]vault.Admin
	joined   []admininvite.Joined // shared-identity joins waiting to be recorded
	invites  []admininvite.Invite
	cursor   int
	mode     int
	pass     textinput.Model
	err      string
	flash    string
	done     bool
	head     hubHead
	acting   string // "phone" or "forget": what devModeRun / devModeDone are about
	recorded bool   // the join notes were handed to the CLI once
	// run removes a phone; tests swap it.
	run func(stdin string, args ...string) (string, string)
}

func newDevicesView(c *admin.Client, p *config.Paths) *devicesView {
	return &devicesView{client: c, paths: p, pass: newFormInput(true), run: runDop,
		head: newHubHead(
			hubRow{"Pair phone", "approve leases and remote claims from an iPhone", (*rootModel).openPairPhone},
			hubRow{"Add machine", "invite another machine of yours", (*rootModel).openInviteDevice},
		)}
}

func (v *devicesView) Init() tea.Cmd { return v.load }
func (v *devicesView) Done() bool    { return v.done }
func (v *devicesView) Flash() string { return v.flash }
func (v *devicesView) SetFlash(f string) {
	v.flash = f
}
func (v *devicesView) takeOpen() func(*rootModel) (tea.Model, tea.Cmd) { return v.head.takeOpen() }

func (v *devicesView) Reload() tea.Cmd {
	if v.mode != devModeList {
		return nil
	}
	return v.load
}

type devicesLoadedMsg struct {
	phones   map[string]vault.Phone
	me       string
	mine     []string // vault.MachinesOf this admin
	self     string
	machines map[string]vault.Machine
	admins   map[string]vault.Admin
	joined   []admininvite.Joined
	invites  []admininvite.Invite
	err      string
}

type phoneRemovedMsg struct{ err string }
type machinesRecordedMsg struct{ err string }

func (v *devicesView) load() tea.Msg {
	vlt, _, err := loadVaultForListing(v.client, v.paths)
	if err != nil {
		if errors.Is(err, vault.ErrNotAttached) {
			return devicesLoadedMsg{err: renderNoVault("devices")}
		}
		if errors.Is(err, vault.ErrSessionEnded) {
			return devicesLoadedMsg{err: renderSessionEnded()}
		}
		return devicesLoadedMsg{err: err.Error()}
	}
	msg := devicesLoadedMsg{phones: vlt.Phones, machines: vlt.Machines, admins: vlt.Admins}
	if st, err := v.client.Status(); err == nil && st.AdminPubkey != "" {
		for n, a := range vlt.Admins {
			if strings.EqualFold(a.Ed25519Pubkey, st.AdminPubkey) {
				msg.me = n
			}
		}
		for _, n := range vlt.MachinesOf(st.AdminPubkey) {
			if strings.EqualFold(vlt.Machines[n].Ed25519Pubkey, st.AdminPubkey) {
				msg.self = n
				continue
			}
			msg.mine = append(msg.mine, n)
		}
		if notes, err := admininvite.ListJoined(v.paths); err == nil {
			for _, j := range notes {
				if strings.EqualFold(j.Response.Ed25519Pubkey, st.AdminPubkey) {
					msg.joined = append(msg.joined, j)
				}
			}
		}
	}
	if all, err := admininvite.ListInvites(v.paths); err == nil {
		for _, inv := range all {
			if inv.Kind != "team_member" {
				msg.invites = append(msg.invites, *inv)
			}
		}
		sort.Slice(msg.invites, func(i, j int) bool { return msg.invites[i].Name < msg.invites[j].Name })
	}
	return msg
}

// rows is how many list rows the cursor walks: phones, then machines.
func (v *devicesView) rows() int { return len(v.ids) + len(v.mnames) }

// phoneIsAdmin: the phone also joined as an admin of its own (dop-4rd).
func (v *devicesView) phoneIsAdmin(id string) bool {
	for _, m := range v.machines {
		if m.Phone == id {
			return true
		}
	}
	return false
}

func (v *devicesView) selected() (string, vault.Phone) {
	if v.cursor < 0 || v.cursor >= len(v.ids) {
		return "", vault.Phone{}
	}
	return v.ids[v.cursor], v.phones[v.ids[v.cursor]]
}

// selectedMachine is the machine record under the cursor ("" on a phone).
func (v *devicesView) selectedMachine() (string, vault.Machine) {
	i := v.cursor - len(v.ids)
	if i < 0 || i >= len(v.mnames) {
		return "", vault.Machine{}
	}
	return v.mnames[i], v.machines[v.mnames[i]]
}

// ownIdentity: the machine is a team entry of its own (r = team removal).
func (v *devicesView) ownIdentity(m vault.Machine) bool {
	_, ok := v.admins[m.Admin]
	return !m.Shared && m.Admin != "" && ok
}

func (v *devicesView) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if ok, cmd := v.wizMsg(msg, v.mode == devModePass); ok {
		return v, cmd
	}
	switch mm := msg.(type) {
	case devicesLoadedMsg:
		v.loaded, v.loadErr = true, mm.err
		v.phones, v.me, v.invites = mm.phones, mm.me, mm.invites
		v.machines, v.mnames, v.self, v.admins, v.joined = mm.machines, mm.mine, mm.self, mm.admins, mm.joined
		// A phone's own admin shows on its phone row (dop-4rd).
		kept := v.mnames[:0]
		for _, n := range v.mnames {
			if v.machines[n].Phone == "" {
				kept = append(kept, n)
			}
		}
		v.mnames = kept
		v.host = phone.VaultLabel()
		v.ids = v.ids[:0]
		for id := range v.phones {
			v.ids = append(v.ids, id)
		}
		sort.Slice(v.ids, func(i, j int) bool {
			a, b := v.phones[v.ids[i]], v.phones[v.ids[j]]
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return v.ids[i] < v.ids[j]
		})
		v.cursor = max(min(v.cursor, v.rows()-1), 0)
		if v.rows() == 0 && !v.head.on() {
			v.head.at = 0
		}
		if len(v.joined) > 0 && !v.recorded {
			// A machine joined with this identity: it could not save the
			// vault itself, this session records it (once per visit).
			v.recorded = true
			run := v.run
			return v, func() tea.Msg {
				_, err := run("", "team", "__machine", "record-joined")
				return machinesRecordedMsg{err: err}
			}
		}
	case machinesRecordedMsg:
		if mm.err != "" {
			v.err = "Recording the joined machine failed: " + firstLine(mm.err)
			return v, nil
		}
		v.flash = "Recorded " + plural(len(v.joined), "machine") + " that joined with your identity."
		return v, v.load
	case phoneRemovedMsg:
		if v.acting == "forget" {
			if mm.err != "" {
				v.mode, v.err = devModeForget, "Remove failed: "+firstLine(mm.err)
				return v, nil
			}
			v.mode = devModeDone
			return v, nil
		}
		if mm.err != "" {
			v.mode, v.err = devModePass, "Remove failed: "+firstLine(mm.err)
			v.pass.Reset()
			return v, nil
		}
		v.mode = devModeDone
	case tea.KeyMsg:
		return v.key(mm)
	}
	return v, nil
}

// removeRow is r on the row under the cursor: a phone asks the approval
// passphrase; a machine with its own identity opens the team removal;
// a shared one confirms dropping the record.
func (v *devicesView) removeRow() (tea.Model, tea.Cmd) {
	if v.cursor < len(v.ids) {
		v.mode, v.acting = devModePass, "phone"
		v.pass.Reset()
		return v, nil
	}
	_, m := v.selectedMachine()
	if v.ownIdentity(m) {
		entry := m.Admin
		v.mode = devModeList
		v.head.openFlow(func(r *rootModel) (tea.Model, tea.Cmd) {
			r.child = newTeamRemoveViewFor(r.adminClient, r.paths, entry)
			return r, r.child.Init()
		})
		return v, nil
	}
	v.mode, v.acting = devModeForget, "forget"
	return v, nil
}

func (v *devicesView) key(mm tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := mm.String()
	if !v.loaded || v.loadErr != "" {
		if k == "esc" || k == "ctrl+c" || k == "q" {
			v.done = true
		}
		return v, nil
	}
	v.flash = ""
	if k != "enter" {
		v.err = ""
	}
	switch v.mode {
	case devModeRun:
		return v, nil
	case devModeDone:
		if k == "enter" {
			if v.acting == "forget" {
				n, _ := v.selectedMachine()
				v.mode, v.flash = devModeList, "Forgot "+n+". It still holds your admin key."
				return v, v.load
			}
			_, p := v.selected()
			v.mode, v.flash = devModeList, "Removed "+p.Name+". Delete the pairing in the app too."
			return v, v.load
		}
		return v, nil
	case devModeDetail:
		switch k {
		case "esc", "backspace", "enter":
			v.mode = devModeList
		case "q", "ctrl+c":
			v.done = true
		case "r":
			return v.removeRow()
		}
		return v, nil
	case devModeForget:
		switch k {
		case "esc", "n", "N", "ctrl+c":
			v.mode = devModeList
		case "enter", "y", "Y":
			if cmd := v.locked(mm, &v.err); cmd != nil {
				return v, cmd
			}
			n, _ := v.selectedMachine()
			run := v.run
			v.mode = devModeRun
			return v, tea.Batch(v.spinStart(), func() tea.Msg {
				_, err := run("", "team", "__machine", "forget", n)
				return phoneRemovedMsg{err: err}
			})
		}
		return v, nil
	case devModePass:
		switch k {
		case "esc", "ctrl+c":
			v.mode = devModeList
			v.pass.Reset()
		case "enter":
			if v.pass.Value() == "" {
				v.err = "Approval passphrase is required"
				return v, nil
			}
			if cmd := v.locked(mm, &v.err); cmd != nil {
				return v, cmd
			}
			id, _ := v.selected()
			pass, run := v.pass.Value(), v.run
			v.mode = devModeRun
			return v, tea.Batch(v.spinStart(), func() tea.Msg {
				_, err := run(pass, "phone", "remove", id, "--passphrase-stdin")
				return phoneRemovedMsg{err: err}
			})
		default:
			edit(&v.pass, mm)
		}
		return v, nil
	}
	if v.head.key(k, &v.cursor, v.rows()) {
		return v, nil
	}
	switch k {
	case "esc", "q", "ctrl+c", "backspace":
		v.done = true
	case "up", "k":
		stepCursor(&v.cursor, v.rows(), -1)
	case "down", "j":
		stepCursor(&v.cursor, v.rows(), 1)
	case "enter":
		if v.rows() > 0 {
			v.mode = devModeDetail
		}
	case "r":
		if v.rows() > 0 {
			return v.removeRow()
		}
	}
	return v, nil
}

var devListKeys = keyMap{
	short: []key.Binding{keyOpen, hint("r", "remove"), keyBack},
	full: [][]key.Binding{
		{keyMove, hint("enter", "open phone / machine / run a + row"), hint("r", "remove a phone (approval passphrase) or a machine")},
		{keyBack, keyQuit},
	},
	notes: []string{
		"A paired phone's signed answer approves leases and remote claims, like the approval passphrase.",
		"A machine with its own identity is a team entry: r removes it with the rotation checklist.",
		"Older machines: mark them from Team (m on the member row).",
	},
}

func phoneFP(p vault.Phone) string {
	s, err1 := phone.ParsePub(p.SigningPub)
	a, err2 := phone.ParsePub(p.AgreementPub)
	if err1 != nil || err2 != nil {
		return "?"
	}
	return phone.Fingerprint(s, a)
}

// machineWord is a machine row's second column.
func (v *devicesView) machineWord(m vault.Machine) string {
	w := "shared identity"
	switch {
	case v.ownIdentity(m):
		w = "own identity · team " + m.Admin
	case !m.Shared:
		w = "own identity · off the team"
	}
	return w
}

// machineRows is the machine detail's kv rows.
func (v *devicesView) machineRows(name string, m vault.Machine) [][2]string {
	rows := [][2]string{{"name", name}, {"hostname", m.Hostname}}
	if m.Shared {
		rows = append(rows, [2]string{"identity", "shared: the same admin key as this machine"})
	} else {
		rows = append(rows, [2]string{"identity", "its own: team entry " + m.Admin}, [2]string{"ed25519", midTrunc(m.Ed25519Pubkey, 24)})
	}
	if !m.JoinedAt.IsZero() {
		rows = append(rows, [2]string{"joined", m.JoinedAt.Local().Format(timeFmt)})
	}
	if m.Invite != "" {
		rows = append(rows, [2]string{"invite", m.Invite})
	}
	return rows
}

func (v *devicesView) View() string {
	const title = "Devices"
	if !v.loaded {
		return frame(v.width, v.height, title, nil, "", []string{mutedSt.Render("  loading…")}, "", "")
	}
	if v.loadErr != "" {
		return v.notice(title, v.loadErr)
	}
	id, p := v.selected()
	mn, mach := v.selectedMachine()
	switch v.mode {
	case devModePass:
		return v.screen("Remove "+p.Name, "", "Approval passphrase · its answers stop counting", []string{inputRow(&v.pass)}, "", v.err, "", wizKeys("remove"))
	case devModeForget:
		body := strings.Split(strings.TrimRight(kv(v.machineRows(mn, mach)...), "\n"), "\n")
		body = append(body, "", dangerSt.Render("! This machine shares your admin key."),
			mutedSt.Render("  Removing the record does not cut it off: it can still decrypt the vault"),
			mutedSt.Render("  and act as you. To cut it off, rotate your admin identity (a new key"),
			mutedSt.Render("  on a machine you keep, then dop team remove on this key's entry)."))
		return v.confirmScreen("Forget "+mn+"?", body, "forget", v.err)
	case devModeRun:
		if v.acting == "forget" {
			return v.running(title, "Forgetting "+mn)
		}
		return v.running(title, "Removing "+p.Name)
	case devModeDone:
		if v.acting == "forget" {
			return v.doneScreen("Machine forgotten", [][2]string{{"machine", mn}}, "It still holds your admin key until you rotate it.", "")
		}
		return v.doneScreen("Phone removed", [][2]string{{"phone", p.Name}, {"device", id}}, "Delete the pairing in the app too.", "")
	case devModeDetail:
		if mn != "" {
			body := strings.Split(strings.TrimRight(kv(v.machineRows(mn, mach)...), "\n"), "\n")
			return frame(v.width, v.height, mn, nil, "machine", body, "", footer(v.width, hint("r", "remove"), keyBack))
		}
		body := strings.Split(strings.TrimRight(kv([2]string{"name", p.Name}, [2]string{"device", id},
			[2]string{"fingerprint", phoneFP(p)}, [2]string{"relay", p.RelayURL},
			[2]string{"paired", p.PairedAt.Local().Format(timeFmt)}), "\n"), "\n")
		return frame(v.width, v.height, p.Name, nil, "phone", body, "", footer(v.width, hint("r", "remove"), keyBack))
	}

	km := devListKeys
	st := status{err: v.err, flash: v.flash}
	cursor := v.head.listCursor(v.cursor)
	body := v.head.lines(&st)
	body = append(body, "  "+mutedSt.Render(padTrunc("phones", nameColW)+"  fingerprint"))
	if len(v.ids) == 0 {
		body = append(body, mutedSt.Render("  No paired phones yet."))
	}
	for i, pid := range v.ids {
		ph := v.phones[pid]
		cells := padTrunc(ph.Name, nameColW)
		fp := phoneFP(ph)
		if v.phoneIsAdmin(pid) {
			fp += " · approves while your Mac is off"
		}
		if i == cursor {
			body = append(body, focusSt.Render("› "+cells+"  "+fp))
			st.setHint("device " + midTrunc(pid, 16) + " · paired " + ph.PairedAt.Local().Format(timeFmt) + " · " + ph.RelayURL)
			continue
		}
		body = append(body, "  "+bodySt.Render(cells)+"  "+mutedSt.Render(fp))
	}
	body = append(body, "", "  "+mutedSt.Render("machines"))
	me := "this machine"
	if v.me != "" {
		me += " · admin " + v.me
	}
	if v.self != "" {
		me += " · own identity"
	}
	body = append(body, "  "+bodySt.Render(padTrunc(v.host, nameColW))+"  "+mutedSt.Render(me))
	for i, n := range v.mnames {
		m := v.machines[n]
		cells, word := padTrunc(n, nameColW), v.machineWord(m)
		if len(v.ids)+i == cursor {
			body = append(body, focusSt.Render("› "+cells+"  "+word))
			hintTxt := "hostname " + displayOr(m.Hostname, "unknown")
			if !m.JoinedAt.IsZero() {
				hintTxt += " · joined " + m.JoinedAt.Local().Format("2006-01-02")
			}
			if m.Shared {
				hintTxt += " · shares your admin key"
			}
			st.setHint(hintTxt)
			continue
		}
		body = append(body, "  "+bodySt.Render(cells)+"  "+mutedSt.Render(word))
	}
	for _, j := range v.joined {
		body = append(body, "  "+bodySt.Render(padTrunc(j.Name, nameColW))+"  "+mutedSt.Render("joined · shared identity · recording…"))
	}
	for _, inv := range v.invites {
		body = append(body, "  "+bodySt.Render(padTrunc(inv.Name, nameColW))+"  "+mutedSt.Render("invite · "+inviteLeft(inv)))
	}
	if cursor < 0 || v.rows() == 0 {
		km.short = []key.Binding{keyOpen, keyBack}
	}
	body = km.overlay(body, v.width, frameRows(v.height), v.help)
	ctx := plural(len(v.ids), "phone")
	if n := len(v.mnames); n > 0 {
		ctx += " · " + plural(n+1, "machine")
	}
	return frame(v.width, v.height, title, nil, ctx, body, st.String(), km.footerLine(v.width, v.help))
}

// ---------- Pair phone ----------
//
// The TUI side of `dop phone pair`: the slot, link and polling come
// from internal/phone (the same code the CLI runs); the save goes
// through `dop phone __store-pairing`, which checks the approval
// passphrase and the phone's answer again before the vault takes it.

const (
	pairStepRelay   = 0 // no relay configured: ask for its URL
	pairStepOpen    = 1 // opening the slot
	pairStepWait    = 2 // QR + link, polling
	pairStepCompare = 3 // fingerprint + approval passphrase
	pairStepSave    = 4
	pairStepDone    = 5
	pairStepFailed  = 6
	pairStepAdmin   = 7 // dop-4rd: the phone joins as an admin of its own
)

type phonePairView struct {
	wiz
	client *admin.Client
	paths  *config.Paths
	step   int
	relay  textinput.Model
	pass   textinput.Model
	sess   *phone.PairSession
	resp   *phone.PairResponse
	keys   phone.PairedKeys
	label  string
	err    string
	flash  string
	done   bool
	poll   time.Duration
	until  time.Time // the relay keeps the slot 10 minutes
	copied bool      // c put the link on the clipboard

	// adminPub is the key the phone will trust for cards; store saves
	// the phone (stdin: passphrase line, then the request JSON). Tests
	// swap both.
	adminPub func() ([]byte, error)
	store    func(stdin string) string
	// makeAdmin runs `phone make-admin` (dop-4rd) with the approval
	// passphrase; adminOut / adminErr are what it said. Tests swap it.
	makeAdmin func(pass, deviceID string) (string, string)
	adminOut  string
	adminErr  string
	// askedRelay: no relay was configured, the operator typed (or
	// kept the prefilled) URL; a successful pairing saves it as the
	// phone_relay preference. pairedRelay is the relay of a phone
	// already in the vault, the field's prefill.
	askedRelay  bool
	relaySaved  bool
	prefilled   string
	pairedRelay func() string
}

func newPhonePairView(c *admin.Client, p *config.Paths) *phonePairView {
	v := &phonePairView{client: c, paths: p, relay: newFormInput(false), pass: newFormInput(true), poll: time.Second}
	v.adminPub = func() ([]byte, error) {
		st, err := c.Status()
		if err != nil {
			return nil, err
		}
		return hexKey(st.AdminPubkey)
	}
	v.store = func(stdin string) string {
		_, err := runDop(stdin, "phone", "__store-pairing")
		return err
	}
	v.makeAdmin = func(pass, deviceID string) (string, string) {
		return runDop(pass, "phone", "make-admin", deviceID, "--passphrase-stdin")
	}
	if d, err := time.ParseDuration(os.Getenv("DOP_PHONE_POLL")); err == nil && d > 0 {
		v.poll = d
	}
	v.pairedRelay = func() string {
		if c == nil {
			return ""
		}
		vlt, _, err := loadVaultForListing(c, p)
		if err != nil {
			return ""
		}
		return pairedPhoneRelay(vlt.Phones)
	}
	v.relay.Placeholder = "https://relay.example.com"
	if u := phone.RelayURL("", userprefs.Load(p).PhoneRelay); u != "" {
		v.relay.SetValue(u)
		v.step = pairStepOpen
	} else {
		v.askedRelay = true
	}
	return v
}

// pairedPhoneRelay is the relay of the most recently paired phone that
// has one ("" when none).
func pairedPhoneRelay(phones map[string]vault.Phone) string {
	best, at := "", time.Time{}
	for _, ph := range phones {
		if ph.RelayURL != "" && (best == "" || ph.PairedAt.After(at)) {
			best, at = ph.RelayURL, ph.PairedAt
		}
	}
	return strings.TrimRight(best, "/")
}

// pairRelayMsg carries the prefill for the relay field.
type pairRelayMsg struct{ url string }

func (m *rootModel) openPairPhone() (tea.Model, tea.Cmd) {
	v := newPhonePairView(m.adminClient, m.paths)
	m.child = v
	return m, v.Init()
}

func (v *phonePairView) Init() tea.Cmd {
	if v.step == pairStepOpen {
		return tea.Batch(v.spinStart(), v.open())
	}
	look := v.pairedRelay
	return func() tea.Msg { return pairRelayMsg{url: look()} }
}
func (v *phonePairView) Done() bool    { return v.done }
func (v *phonePairView) Flash() string { return v.flash }

type pairOpenedMsg struct {
	sess *phone.PairSession
	err  error
}
type pairPollMsg struct {
	resp *phone.PairResponse
	err  error
}
type pairSavedMsg struct{ err string }

func (v *phonePairView) open() tea.Cmd {
	url, pub := strings.TrimRight(strings.TrimSpace(v.relay.Value()), "/"), v.adminPub
	return func() tea.Msg {
		k, err := pub()
		if err != nil {
			return pairOpenedMsg{err: err}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s, err := phone.StartPairing(ctx, url, phone.VaultLabel(), k)
		return pairOpenedMsg{sess: s, err: err}
	}
}

// pollAfter checks the slot once, d from now.
func (v *phonePairView) pollAfter(d time.Duration) tea.Cmd {
	s := v.sess
	return tea.Tick(d, func(time.Time) tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		r, err := s.Poll(ctx)
		return pairPollMsg{resp: r, err: err}
	})
}

// refuse tells the phone the Mac did not store it (best effort).
func (v *phonePairView) refuse() tea.Cmd {
	s := v.sess
	if s == nil || v.resp == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Confirm(ctx, false)
		return nil
	}
}

func (v *phonePairView) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	typing := v.step == pairStepRelay || v.step == pairStepCompare
	if ok, cmd := v.wizMsg(msg, typing); ok {
		return v, cmd
	}
	switch mm := msg.(type) {
	case pairRelayMsg:
		if v.step == pairStepRelay && v.relay.Value() == "" && mm.url != "" {
			v.relay.SetValue(mm.url)
			v.relay.CursorEnd()
			v.prefilled = mm.url
		}
		return v, nil
	case pairOpenedMsg:
		if mm.err != nil {
			v.step, v.err = pairStepRelay, firstLine(mm.err.Error())
			return v, nil
		}
		v.sess, v.step, v.until = mm.sess, pairStepWait, time.Now().Add(10*time.Minute)
		return v, v.pollAfter(v.poll)
	case pairPollMsg:
		if v.step != pairStepWait {
			return v, nil // cancelled meanwhile
		}
		switch {
		case mm.resp != nil:
			keys, err := v.sess.Verify(mm.resp)
			v.resp = mm.resp
			if err != nil {
				v.step, v.err = pairStepFailed, err.Error()
				return v, v.refuse()
			}
			v.keys, v.label, v.step, v.err = keys, phone.Label(mm.resp, ""), pairStepCompare, ""
			v.pass.Reset()
			return v, nil
		case phone.Final(mm.err):
			v.step, v.err = pairStepFailed, mm.err.Error()
			return v, nil
		case time.Now().After(v.until):
			v.step, v.err = pairStepFailed, phone.ErrPairTimeout.Error()
			return v, nil
		case mm.err != nil:
			v.err = firstLine(mm.err.Error()) + " — retrying"
		default:
			v.err = ""
		}
		return v, v.pollAfter(v.poll)
	case pairSavedMsg:
		if v.step != pairStepSave {
			return v, nil
		}
		if mm.err != "" {
			v.step, v.err = pairStepCompare, firstLine(mm.err)
			v.pass.Reset()
			return v, nil
		}
		v.step, v.err = pairStepDone, ""
		v.flash = "Paired " + v.label + "."
		if v.askedRelay {
			// The next pairing does not ask again.
			if ok, err := userprefs.RememberPhoneRelay(v.paths, v.sess.RelayURL); err == nil && ok {
				v.relaySaved = true
				v.flash = "Paired " + v.label + ". Relay saved for the next pairing."
			}
		}
		// The phone hears "confirmed", then gets its admin setup card:
		// it joins as an admin of its own, by default (dop-4rd).
		s, pass, id, mk := v.sess, v.pass.Value(), v.resp.DeviceID, v.makeAdmin
		v.pass.Reset()
		v.step = pairStepAdmin
		return v, tea.Batch(v.spinStart(), func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = s.Confirm(ctx, true)
			cancel()
			out, err := mk(pass, id)
			return pairAdminMsg{out: out, err: err}
		})
	case pairAdminMsg:
		if v.step != pairStepAdmin {
			return v, nil
		}
		v.step, v.adminOut, v.adminErr = pairStepDone, mm.out, mm.err
		return v, nil
	case tea.KeyMsg:
		return v.key(mm)
	}
	return v, nil
}

func (v *phonePairView) key(mm tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := mm.String()
	if k != "enter" && v.step != pairStepWait {
		v.err = ""
	}
	switch v.step {
	case pairStepRelay:
		switch k {
		case "esc", "ctrl+c":
			v.done = true
		case "enter":
			u := strings.TrimSpace(v.relay.Value())
			if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
				v.err = "The relay URL starts with https://"
				return v, nil
			}
			v.step = pairStepOpen
			return v, tea.Batch(v.spinStart(), v.open())
		default:
			edit(&v.relay, mm)
		}
	case pairStepOpen, pairStepSave, pairStepAdmin:
		if k == "ctrl+c" {
			v.done = true
		}
	case pairStepWait:
		switch k {
		case "esc", "ctrl+c":
			v.done, v.flash = true, "Pairing cancelled."
		case "c":
			v.copied = clipboardCopy(v.sess.Link)
		}
	case pairStepCompare:
		switch k {
		case "esc", "ctrl+c":
			v.done, v.flash = true, "Pairing refused: "+v.label+" was not stored."
			return v, v.refuse()
		case "enter":
			if v.pass.Value() == "" {
				v.err = "Approval passphrase is required"
				return v, nil
			}
			if cmd := v.locked(mm, &v.err); cmd != nil {
				return v, cmd
			}
			req, _ := json.Marshal(v.sess.StoreRequest(v.resp, ""))
			stdin, store := v.pass.Value()+"\n"+string(req), v.store
			v.step = pairStepSave
			return v, tea.Batch(v.spinStart(), func() tea.Msg { return pairSavedMsg{err: store(stdin)} })
		default:
			edit(&v.pass, mm)
		}
	case pairStepDone, pairStepFailed:
		if k == "enter" || k == "esc" || k == "ctrl+c" {
			v.done = true
		}
	}
	return v, nil
}

// qrLines is the link as a half-block QR code, or nil when it does not
// fit in rows body rows (the link alone is shown then).
func qrLines(link string, rows, width int) []string {
	var b strings.Builder
	qrterminal.GenerateWithConfig(link, qrterminal.Config{Level: qrterminal.L, Writer: &b, HalfBlocks: true,
		BlackChar: qrterminal.BLACK_BLACK, WhiteBlackChar: qrterminal.WHITE_BLACK, WhiteChar: qrterminal.WHITE_WHITE,
		BlackWhiteChar: qrterminal.BLACK_WHITE, QuietZone: 2})
	lines := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
	if len(lines) > rows || (len(lines) > 0 && len([]rune(lines[0]))+2 > width) {
		return nil
	}
	for i := range lines {
		lines[i] = "  " + lines[i]
	}
	return lines
}

func (v *phonePairView) View() string {
	const title = "Pair phone"
	w := v.wiz
	switch v.step {
	case pairStepRelay:
		helper := "Saved as the phone_relay preference once the phone is paired."
		if v.relay.Value() != "" && v.relay.Value() == v.prefilled {
			helper = "From a phone already paired; saved as phone_relay once paired."
		}
		return w.screen(title, "", "Relay URL · the phone and this Mac meet there",
			[]string{inputRow(&v.relay)}, helper, v.err, "", wizKeys("next"))
	case pairStepOpen:
		return w.running(title, "Opening a pairing slot on "+v.relay.Value())
	case pairStepWait:
		width := v.width
		if width <= 0 {
			width = 80
		}
		intro := []string{mutedSt.Render("  Scan with DOP on your iPhone, or paste the link into the app.")}
		link := []string{""}
		for i, l := 0, []rune(v.sess.Link); i < len(l); i += max(width-4, 20) {
			link = append(link, "  "+bodySt.Render(string(l[i:min(i+max(width-4, 20), len(l))])))
		}
		var body []string
		if qr := qrLines(v.sess.Link, frameRows(v.height)-len(intro)-len(link)-1, width); qr != nil {
			body = append(append(append(intro, ""), qr...), link...)
		} else {
			body = append(append(intro, link...), "", mutedSt.Render("  A taller window shows the QR code."))
		}
		st := status{err: v.err}
		st.setHint("waiting for the phone… · slot open " + shortDuration(time.Until(v.until)))
		if v.copied {
			st.setFlash("link copied")
		}
		return frame(v.width, v.height, title, nil, "", body, st.String(), footer(v.width, hint("c", "copy link"), keyCancel))
	case pairStepCompare, pairStepSave:
		body := strings.Split(strings.TrimRight(kv([2]string{"phone", v.label}, [2]string{"device", v.resp.DeviceID},
			[2]string{"fingerprint", v.keys.Fingerprint}), "\n"), "\n")
		body = append(body, "", dangerSt.Render("  ! The fingerprint must match the one on the phone."),
			mutedSt.Render("  Its signed answers will approve leases and remote claims, like the approval passphrase."), "")
		if v.step == pairStepSave {
			body = append(body, "  "+v.spin.View()+" "+mutedSt.Render("saving to the vault…"))
			return frame(v.width, v.height, "Pair "+v.label, nil, "", body, "", "")
		}
		body = append(body, "  "+mutedSt.Render("Approval passphrase"), inputRow(&v.pass))
		km := keyMap{short: []key.Binding{hint("enter", "pair"), hint("esc", "refuse")},
			full: [][]key.Binding{{hint("enter", "store the phone"), hint("esc", "refuse it (fingerprints differ)")}}}
		body = km.overlay(body, v.width, frameRows(v.height), v.help)
		return frame(v.width, v.height, "Pair "+v.label, nil, "", body, status{err: v.err}.String(), km.footerLine(v.width, v.help))
	case pairStepAdmin:
		body := strings.Split(strings.TrimRight(kv([2]string{"phone", v.label}, [2]string{"fingerprint", v.keys.Fingerprint}), "\n"), "\n")
		body = append(body, "",
			mutedSt.Render("  This phone will approve leases and claims while your Mac is off,"),
			mutedSt.Render("  with its own admin key, locked by Face ID. Nothing to type on the phone."),
			"", "  "+v.spin.View()+" "+bodySt.Render("Finishing setup: confirm with Face ID on the phone…"))
		return frame(v.width, v.height, "Pair "+v.label, nil, "", body, "", footer(v.width, hint("ctrl+c", "leave (the phone stays paired)")))
	case pairStepDone:
		rows := [][2]string{{"phone", v.label}, {"device", v.resp.DeviceID}, {"fingerprint", v.keys.Fingerprint}}
		if v.relaySaved {
			rows = append(rows, [2]string{"relay", v.sess.RelayURL + " (saved as phone_relay)"})
		}
		if v.adminErr != "" {
			rows = append(rows, [2]string{"admin", "not set up: " + firstLine(lastLineOf(v.adminErr))})
			return w.doneScreen("Phone paired", rows, "It approves while this Mac is on. Retry the admin setup: dop phone make-admin "+v.label, "")
		}
		rows = append(rows, [2]string{"admin", "yes: approves while your Mac is off"})
		return w.doneScreen("Phone paired", rows, "Try it: dop phone test", "")
	}
	return frame(v.width, v.height, title, nil, "", []string{dangerSt.Render("  ! " + v.err)}, "", footer(v.width, hint("enter", "done")))
}

type pairAdminMsg struct{ out, err string }

// hexKey decodes a 32-byte ed25519 public key.
func hexKey(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errors.New("admin session has no ed25519 key")
	}
	return b, nil
}
