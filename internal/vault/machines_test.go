package vault

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// dop-c6l.5 — machine records round-trip, merge per key, and resolve to
// their owner from any of the owner's identities.
func TestMachinesYAMLRoundtrip(t *testing.T) {
	at := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	v := &Vault{SchemaVersion: SchemaVersion, Machines: map[string]Machine{
		"cam-mini": {Owner: "aa", Hostname: "cam-mini.local", JoinedAt: at, Shared: true, Invite: "3f9a0c1d2e4b5a69"},
		"cam-air":  {Owner: "aa", Hostname: "cam-air", JoinedAt: at, Admin: "cam-air", Ed25519Pubkey: "bb"},
	}}
	b, err := EmitPlain(v)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "machines:") || !strings.Contains(string(b), "shared: true") {
		t.Fatalf("yaml:\n%s", b)
	}
	back, err := ParsePlain(b)
	if err != nil {
		t.Fatal(err)
	}
	for n, m := range v.Machines {
		if !back.Machines[n].Equal(m) {
			t.Errorf("%s: %+v != %+v", n, back.Machines[n], m)
		}
	}
	if empty, _ := EmitPlain(&Vault{SchemaVersion: SchemaVersion}); strings.Contains(string(empty), "machines") {
		t.Fatal("empty machines map must be omitted")
	}
}

func TestMergeMachines(t *testing.T) {
	m := Machine{Owner: "aa", Hostname: "h", JoinedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	edited := m
	edited.Hostname = "h2"
	base := &Vault{Machines: map[string]Machine{"keep": m, "gone": m, "edit": m}}
	local := &Vault{Machines: map[string]Machine{"keep": m, "gone": m, "edit": edited, "new-local": m}}
	remote := &Vault{Machines: map[string]Machine{"keep": m, "edit": m, "new-remote": m}} // remote removed "gone"
	r := Merge(base, local, remote)
	if len(r.Conflicts) != 0 {
		t.Fatalf("conflicts %+v", r.Conflicts)
	}
	var got []string
	for k := range r.Merged.Machines {
		got = append(got, k)
	}
	for _, k := range []string{"keep", "new-local", "new-remote", "edit"} {
		if _, ok := r.Merged.Machines[k]; !ok {
			t.Errorf("missing %s in %v", k, got)
		}
	}
	if _, ok := r.Merged.Machines["gone"]; ok {
		t.Error("remote removal not honoured")
	}
	if r.Merged.Machines["edit"].Hostname != "h2" {
		t.Error("local edit lost")
	}
	// A pull with no machines anywhere keeps the field nil (omitted).
	if r := Merge(&Vault{}, &Vault{}, &Vault{}); r.Merged.Machines != nil {
		t.Error("machines map invented")
	}
	// Both sides add the same name differently: a conflict, local kept.
	other := m
	other.Hostname = "elsewhere"
	r = Merge(&Vault{}, &Vault{Machines: map[string]Machine{"x": m}}, &Vault{Machines: map[string]Machine{"x": other}})
	if len(r.Conflicts) != 1 || r.Conflicts[0].Kind != "machines" || r.Merged.Machines["x"].Hostname != "h" {
		t.Fatalf("add/add: %+v %+v", r.Conflicts, r.Merged.Machines)
	}
}

func TestMachinesOfAndDrop(t *testing.T) {
	v := &Vault{Machines: map[string]Machine{
		"cam-mini": {Owner: "AA", Shared: true},
		"cam-air":  {Owner: "aa", Admin: "cam-air", Ed25519Pubkey: "bb"},
		"alex-pc":  {Owner: "cc", Shared: true},
	}}
	want := []string{"cam-air", "cam-mini"}
	for _, pub := range []string{"aa", "BB"} { // the owner, or its separate identity
		if got := v.MachinesOf(pub); !reflect.DeepEqual(got, want) {
			t.Errorf("MachinesOf(%s) = %v", pub, got)
		}
	}
	if got := v.PutMachine("cam-mini", Machine{Owner: "aa", Hostname: "other"}); got != "cam-mini-2" {
		t.Errorf("PutMachine on a taken name: %q", got)
	}
	if got := v.PutMachine("cam-air", Machine{Owner: "aa", Admin: "cam-air", Ed25519Pubkey: "bb", Hostname: "air"}); got != "cam-air" {
		t.Errorf("PutMachine on the same team entry: %q", got)
	}
	// Removing admin cam-air drops its record only; removing aa drops its shared machines.
	if got := v.DropAdminMachines("cam-air", "bb"); !reflect.DeepEqual(got, []string{"cam-air"}) {
		t.Errorf("drop cam-air: %v", got)
	}
	if got := v.DropAdminMachines("cam", "aa"); !reflect.DeepEqual(got, []string{"cam-mini"}) {
		t.Errorf("drop aa: %v (cam-mini-2 is not shared)", got)
	}
}
