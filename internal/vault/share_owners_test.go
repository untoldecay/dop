package vault

import (
	"reflect"
	"testing"
)

func TestShareOwnership(t *testing.T) {
	const mac, old, phone, mate = "aa01", "bb02", "cc03", "dd04"
	v := &Vault{
		Integrations: map[string]Integration{
			"Boiler-admin": {Protected: true, Owner: mac},
			"Cloud":        {Protected: true, Owner: old, Owners: []string{mac}},
			"Mates":        {Protected: true, Owner: mate},
			"open":         {},
		},
		Grants: map[string]Grant{
			"boiler.super": {Integration: "Boiler-admin", Protected: true, Owner: mac}, // copy of the integration lock
			"open.locked":  {Integration: "open", Protected: true, Owner: mac},         // own lock, open integration
			"cloud.own":    {Integration: "Cloud", Protected: true, Owner: mac},        // own lock (protector differs)
			"mates.x":      {Integration: "Mates", Protected: true, Owner: mate},       // not ours
			"open.plain":   {Integration: "open"},
		},
	}
	ints, grants := v.ShareOwnership([]string{mac}, phone)
	if want := []string{"Boiler-admin", "Cloud"}; !reflect.DeepEqual(ints, want) {
		t.Fatalf("integrations = %v, want %v", ints, want)
	}
	if want := []string{"cloud.own", "open.locked"}; !reflect.DeepEqual(grants, want) {
		t.Fatalf("grants = %v, want %v", grants, want)
	}
	for _, id := range []string{"boiler.super", "open.locked", "cloud.own"} {
		p, owners := v.GrantProtection(id)
		if !p || !OwnedBy(owners, phone) {
			t.Errorf("%s: phone does not own it (protected=%v owners=%v)", id, p, owners)
		}
	}
	if _, owners := v.GrantProtection("mates.x"); OwnedBy(owners, phone) {
		t.Error("phone got a teammate's grant")
	}
	// Idempotent.
	if i, g := v.ShareOwnership([]string{mac}, phone); len(i)+len(g) != 0 {
		t.Errorf("second run changed %v %v", i, g)
	}
	if n := v.DropOwner(phone); n != 4 {
		t.Errorf("DropOwner changed %d lists, want 4", n)
	}
	if _, owners := v.GrantProtection("cloud.own"); OwnedBy(owners, phone) {
		t.Error("phone still owns cloud.own after DropOwner")
	}
	if !v.Integrations["Cloud"].OwnedBy(mac) || v.Integrations["Cloud"].Owner != old {
		t.Error("DropOwner touched another owner")
	}
}
