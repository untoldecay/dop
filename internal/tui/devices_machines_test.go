// dop-c6l.5 — Devices lists this admin's recorded machines; r removes a
// machine (own identity: the team removal; shared: forget the record);
// shared-identity join notes are recorded; Team m marks an entry mine.

package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fray/dop/internal/admininvite"
)

const walkAirPub = "4b6d8f0a2c4e6a8b0d1f3e5a7c9e1b3d5f7a9c2e4f6a8b0c1d3e5f7a9b2c4d6e"

// walkVaultMachines — the fixture plus a separate-identity machine of
// cam's (an admin entry + its record), a shared one, and alex's machine.
func walkVaultMachines() string {
	v := strings.Replace(walkVault, "admins:\n", "admins:\n  cam-air:\n    age_recipient: age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj\n"+
		"    ed25519_pubkey: "+walkAirPub+"\n    added_at: 2026-11-02T10:00:00Z\n    note: joined via invite 0123abcd\n", 1)
	return v + walkPhones + `machines:
  cam-air:
    owner: ` + walkPubkey + `
    hostname: cam-air.local
    joined_at: 2026-11-02T10:00:00Z
    admin: cam-air
    ed25519_pubkey: ` + walkAirPub + `
    invite: 0123456789abcdef
  cam-mini:
    owner: ` + walkPubkey + `
    hostname: cam-mini.local
    joined_at: 2026-11-20T08:30:00Z
    shared: true
    invite: aaaabbbbccccdddd
  alex-pc:
    owner: 1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809
    shared: true
`
}

type runLog struct{ calls []string }

func (l *runLog) run(stdin string, args ...string) (string, string) {
	l.calls = append(l.calls, strings.Join(args, " "))
	return "", ""
}

func TestDevicesListsAndRemovesMachines(t *testing.T) {
	r := newHubRig(t)
	must(t, os.WriteFile(filepath.Join(r.paths.Vault, "vault.yaml"), []byte(walkVaultMachines()), 0o600))
	r.hub("3")
	dv := childIs[*devicesView](t, r.m, "devices")
	out := r.view()
	for _, want := range []string{"hub-mac", "this machine · admin cam", "cam-air", "own identity · team cam-air",
		"cam-mini", "shared identity", "1 phone · 3 machines"} {
		if !strings.Contains(out, want) {
			t.Errorf("Devices missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "alex-pc") {
		t.Errorf("another admin's machine listed:\n%s", out)
	}
	log := &runLog{}
	dv.run = log.run

	// Pair phone, Add machine, the phone, cam-air, cam-mini.
	r.keys("down", "down", "down")
	if n, _ := dv.selectedMachine(); n != "cam-air" {
		t.Fatalf("cursor on %q", n)
	}
	r.keys("enter")
	if out := r.view(); !strings.Contains(out, "its own: team entry cam-air") || !strings.Contains(out, "cam-air.local") {
		t.Fatalf("machine detail:\n%s", out)
	}
	r.keys("r")
	tv := childIs[*teamRemoveView](t, r.m, "r on an own-identity machine")
	if tv.target != "cam-air" {
		t.Fatalf("team removal of %q", tv.target)
	}

	// Shared: confirm with the note, forget, done, flash.
	r.hub("3")
	dv = childIs[*devicesView](t, r.m, "devices")
	dv.run = log.run
	r.keys("down", "down", "down", "down", "r")
	out = r.view()
	for _, want := range []string{"Forget cam-mini?", "shares your admin key", "does not cut it off", "enter forget"} {
		if !strings.Contains(out, want) {
			t.Errorf("forget confirm missing %q:\n%s", want, out)
		}
	}
	_, cmd := r.m.Update(walkKey("enter"))
	runCmd(r.m, cmd)
	if dv.mode != devModeDone || len(log.calls) == 0 || log.calls[len(log.calls)-1] != "team __machine forget cam-mini" {
		t.Fatalf("forget: mode %d calls %v", dv.mode, log.calls)
	}
	r.keys("enter")
	if !strings.Contains(r.view(), "Forgot cam-mini. It still holds your admin key.") {
		t.Fatalf("forget flash:\n%s", r.view())
	}
	// esc on the confirm keeps the record.
	r.keys("down", "r", "esc")
	if dv.mode != devModeList {
		t.Fatalf("esc on the forget confirm: mode %d", dv.mode)
	}
}

func TestDevicesRecordsSharedJoins(t *testing.T) {
	r := newHubRig(t)
	must(t, os.WriteFile(filepath.Join(r.paths.Vault, "vault.yaml"), []byte(walkVaultMachines()), 0o600))
	must(t, admininvite.WriteJoined(r.paths, admininvite.Joined{Name: "cam-studio",
		Response: admininvite.Response{InviteID: "9999888877776666", Ed25519Pubkey: walkPubkey, Host: "cam-studio.local"}}))
	must(t, admininvite.WriteJoined(r.paths, admininvite.Joined{Name: "alex-studio",
		Response: admininvite.Response{InviteID: "5555444433332222", Ed25519Pubkey: walkAirPub + "00"}}))
	r.m.child, r.m.stack, r.m.inGroup = nil, nil, -1
	r.keys("3")
	dv := childIs[*devicesView](t, r.m, "devices")
	log := &runLog{}
	dv.run = log.run
	_, cmd := dv.Update(dv.load())
	out := r.view()
	if !strings.Contains(out, "cam-studio") || !strings.Contains(out, "recording…") || strings.Contains(out, "alex-studio") {
		t.Fatalf("pending join notes:\n%s", out)
	}
	runCmd(dv, cmd)
	if len(log.calls) != 1 || log.calls[0] != "team __machine record-joined" {
		t.Fatalf("calls %v", log.calls)
	}
	if !strings.Contains(dv.flash, "Recorded 1 machine") {
		t.Fatalf("flash %q", dv.flash)
	}
	// Once per visit: the reload does not ask again.
	_, cmd = dv.Update(dv.load())
	if cmd != nil {
		t.Fatal("record-joined asked twice")
	}
}

func TestTeamMarkMine(t *testing.T) {
	r := newHubRig(t)
	must(t, os.WriteFile(filepath.Join(r.paths.Vault, "vault.yaml"), []byte(walkVaultMachines()), 0o600))
	r.hub("4")
	tv := childIs[*teamListView](t, r.m, "team")
	log := &runLog{}
	tv.run = log.run
	out := r.view()
	if !strings.Contains(out, "your machine · joined via invite 0123abcd") || !strings.Contains(out, "you · this machine") {
		t.Fatalf("Team marks:\n%s", out)
	}
	// Invite member, Add by key, then the members by name: alex, cam, cam-air.
	r.keys("down", "down")
	_, cmd := r.m.Update(walkKey("m"))
	runCmd(r.m, cmd)
	if len(log.calls) != 1 || log.calls[0] != "team __machine mine alex" {
		t.Fatalf("calls %v", log.calls)
	}
	if !strings.Contains(r.view(), "Marked alex as one of your machines") {
		t.Fatalf("mark flash:\n%s", r.view())
	}
	// cam is this admin's own entry; cam-air is marked already.
	r.keys("down", "m")
	if !strings.Contains(tv.actionErr, "your own entry") {
		t.Fatalf("m on own entry: %q", tv.actionErr)
	}
	r.keys("down", "m")
	if !strings.Contains(tv.actionErr, "already one of your machines") {
		t.Fatalf("m on a marked entry: %q", tv.actionErr)
	}
}
