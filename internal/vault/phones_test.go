package vault

import (
	"strings"
	"testing"
	"time"
)

// Phones round-trip through the YAML and a vault without the key still
// loads (dop-cd4.1).
func TestPhonesYAMLRoundtrip(t *testing.T) {
	old, err := ParsePlain([]byte("schema_version: v1\ngrants:\n  g: {integration: i, token: t}\n"))
	if err != nil || len(old.Phones) != 0 {
		t.Fatalf("old vault: %v %+v", err, old.Phones)
	}
	at := time.Date(2026, 11, 29, 14, 3, 0, 0, time.UTC)
	old.Phones = map[string]Phone{"80408eb9b83dbc46": {Name: "Cam's iPhone", SigningPub: "BKrq", AgreementPub: "BALU",
		RelayURL: "https://relay.example", InboxToken: "tok", PairedAt: at, PairedBy: "abcd"}}
	b, err := EmitPlain(old)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "phones:") || !strings.Contains(string(b), "inbox_token: tok") {
		t.Fatalf("yaml:\n%s", b)
	}
	back, err := ParsePlain(b)
	if err != nil {
		t.Fatal(err)
	}
	if got := back.Phones["80408eb9b83dbc46"]; got.Name != "Cam's iPhone" || !got.PairedAt.Equal(at) || got.InboxToken != "tok" {
		t.Fatalf("round-trip: %+v", got)
	}
	empty, _ := EmitPlain(&Vault{SchemaVersion: SchemaVersion})
	if strings.Contains(string(empty), "phones") {
		t.Fatal("empty phones map must be omitted")
	}
}

func TestMergePhones(t *testing.T) {
	p := Phone{Name: "a", SigningPub: "S"}
	base := &Vault{Phones: map[string]Phone{"keep": p, "gone": p}}
	local := &Vault{Phones: map[string]Phone{"keep": p, "gone": p, "new-local": p}}
	remote := &Vault{Phones: map[string]Phone{"keep": p, "new-remote": p}} // remote removed "gone"
	r := Merge(base, local, remote)
	if len(r.Conflicts) != 0 {
		t.Fatalf("conflicts %+v", r.Conflicts)
	}
	for _, k := range []string{"keep", "new-local", "new-remote"} {
		if _, ok := r.Merged.Phones[k]; !ok {
			t.Errorf("missing %s", k)
		}
	}
	if _, ok := r.Merged.Phones["gone"]; ok {
		t.Error("remote removal not honoured")
	}
}
