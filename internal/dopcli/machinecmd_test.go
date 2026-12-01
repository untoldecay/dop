package dopcli

import (
	"os"
	"testing"

	"github.com/fray/dop/internal/admin"
	"github.com/fray/dop/internal/admininvite"
	"github.com/fray/dop/internal/vault"
)

// dop-c6l.5 — machine records: a machine invite approved records the
// joining machine under the inviting admin, a shared-identity join note
// is recorded by a session of that identity, mine / forget, and team
// remove drops the record.
func TestMachineRecords(t *testing.T) {
	paths, client, keys := tokenFixture(t)
	me := keys.AdminPubkey()
	air, err := admin.Generate()
	must(t, err)
	alex, err := admin.Generate()
	must(t, err)
	load := func() *vault.Vault {
		t.Helper()
		v, _, err := loadVaultViaDaemon(client, paths)
		must(t, err)
		return v
	}
	resp := func(k *admin.Keys, host string) *admininvite.Response {
		return &admininvite.Response{Ed25519Pubkey: k.AdminPubkey(), AgeRecipient: k.Age.Recipient().String(), Host: host}
	}

	// Separate identity through a machine invite (the git push after the
	// save fails here: the fixture vault has no remote).
	_ = completeInvite(client, paths, admininvite.Invite{InviteID: "0123456789abcdef", Name: "cam-air", Kind: "device", CreatedByPub: me}, resp(air, "cam-air.local"))
	_ = completeInvite(client, paths, admininvite.Invite{InviteID: "fedcba9876543210", Name: "alex", Kind: "team_member", CreatedByPub: me}, resp(alex, "alex-pc"))
	v := load()
	m, ok := v.Machines["cam-air"]
	if !ok || m.Owner != me || m.Admin != "cam-air" || m.Ed25519Pubkey != air.AdminPubkey() || m.Hostname != "cam-air.local" || m.Shared || m.JoinedAt.IsZero() {
		t.Fatalf("cam-air record: %+v (machines %v)", m, v.Machines)
	}
	if _, ok := v.Machines["alex"]; ok || v.Admins["alex"].Ed25519Pubkey == "" {
		t.Fatalf("a teammate's join is an admin, not one of my machines: %+v", v.Machines)
	}

	// Shared identity: the joining machine leaves a signed note; a note
	// signed by another key is left alone.
	must(t, writeJoinedNote(paths, &admininvite.Invite{InviteID: "aaaabbbbccccdddd", Name: "cam-mini"}, keys))
	must(t, writeJoinedNote(paths, &admininvite.Invite{InviteID: "1111222233334444", Name: "alex-mini"}, alex))
	if rc := runTeamMachine([]string{"record-joined"}); rc != 0 {
		t.Fatalf("record-joined rc=%d", rc)
	}
	v = load()
	if m := v.Machines["cam-mini"]; !m.Shared || m.Owner != me || m.Invite != "aaaabbbbccccdddd" || m.Hostname == "" {
		t.Fatalf("cam-mini record: %+v", m)
	}
	if _, ok := v.Machines["alex-mini"]; ok {
		t.Fatal("another identity's note was recorded")
	}
	if _, err := os.Stat(admininvite.JoinedPath(paths, "aaaabbbbccccdddd")); !os.IsNotExist(err) {
		t.Fatal("recorded note not deleted")
	}
	if _, err := os.Stat(admininvite.JoinedPath(paths, "1111222233334444")); err != nil {
		t.Fatal("another identity's note deleted")
	}

	// mine: refused on this admin's own entry and an unknown one.
	for _, bad := range []string{"me", "nobody", "cam-air"} {
		if rc := runTeamMachine([]string{"mine", bad}); rc == 0 {
			t.Errorf("mine %s succeeded", bad)
		}
	}
	if rc := runTeamMachine([]string{"mine", "alex"}); rc != 0 {
		t.Fatalf("mine alex rc=%d", rc)
	}
	if got := load().MachinesOf(me); len(got) != 3 {
		t.Fatalf("MachinesOf(me) = %v", got)
	}
	// From the separate identity cam-air, the same person's machines.
	if got := load().MachinesOf(air.AdminPubkey()); len(got) != 3 {
		t.Fatalf("MachinesOf(cam-air) = %v", got)
	}

	// forget: a separate identity is refused (team remove), shared goes.
	if rc := runTeamMachine([]string{"forget", "cam-air"}); rc == 0 {
		t.Fatal("forget on a separate identity succeeded")
	}
	if rc := runTeamMachine([]string{"forget", "cam-mini"}); rc != 0 {
		t.Fatalf("forget cam-mini rc=%d", rc)
	}
	if _, ok := load().Machines["cam-mini"]; ok {
		t.Fatal("cam-mini still recorded")
	}

	// team remove drops the removed entry's record.
	if rc := runTeamRemove([]string{"--name", "cam-air", "--force"}); rc != 0 {
		t.Fatalf("team remove rc=%d", rc)
	}
	v = load()
	if _, ok := v.Machines["cam-air"]; ok {
		t.Fatalf("cam-air record survived its removal: %+v", v.Machines)
	}
	if _, ok := v.Machines["alex"]; !ok {
		t.Fatal("another machine's record dropped")
	}
}
