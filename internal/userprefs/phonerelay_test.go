package userprefs

import (
	"testing"

	"github.com/fray/dop/internal/config"
)

func TestRememberPhoneRelay(t *testing.T) {
	paths := &config.Paths{Root: t.TempDir()}
	must := func(want bool, url string) {
		t.Helper()
		got, err := RememberPhoneRelay(paths, url)
		if err != nil || got != want {
			t.Fatalf("RememberPhoneRelay(%q) = %v, %v; want %v", url, got, err, want)
		}
	}
	must(false, "")
	must(true, "https://relay.example.com/")
	if got := Load(paths).PhoneRelay; got != "https://relay.example.com" {
		t.Fatalf("saved %q", got)
	}
	must(false, "https://relay.example.com")
	p := Load(paths)
	p.Harness = HarnessCodex
	if err := Save(paths, p); err != nil {
		t.Fatal(err)
	}
	must(true, "https://other.example.com")
	if p := Load(paths); p.PhoneRelay != "https://other.example.com" || p.Harness != HarnessCodex {
		t.Fatalf("other prefs must survive: %+v", p)
	}
}
