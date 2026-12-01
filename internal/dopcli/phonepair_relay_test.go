package dopcli

import (
	"testing"

	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/userprefs"
)

// dop-c6l.6 — a relay passed with --relay is remembered once a pairing
// succeeded; one from the env or the preference is not written back.
func TestRememberPairRelay(t *testing.T) {
	paths := &config.Paths{Root: t.TempDir()}
	rememberPairRelay(paths, "", "https://env-relay.example.com")
	if got := userprefs.Load(paths).PhoneRelay; got != "" {
		t.Fatalf("env / preference relay written back: %q", got)
	}
	rememberPairRelay(paths, "https://relay.example.com/", "https://relay.example.com")
	if got := userprefs.Load(paths).PhoneRelay; got != "https://relay.example.com" {
		t.Fatalf("--relay not remembered: %q", got)
	}
}
