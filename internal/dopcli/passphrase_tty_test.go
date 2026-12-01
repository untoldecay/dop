package dopcli

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

// dop-clw — a passphrase prompt with no terminal says what to do
// instead of failing with ENODEV, and `dop phone pair` says it before
// it opens a pairing slot.
func TestPassphraseWithoutTTY(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	orig := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = orig })

	if _, err := readPassphrase("Passphrase: ", false); !errors.Is(err, errNoTTY) {
		t.Fatalf("readPassphrase without a TTY: %v", err)
	}
	if err := passphraseInput(true); err != nil {
		t.Fatalf("--passphrase-stdin needs no TTY: %v", err)
	}
	_, _ = w.WriteString("s3cret\n")
	if got, err := readPassphrase("", true); err != nil || got != "s3cret" {
		t.Fatalf("stdin passphrase: %q %v", got, err)
	}

	// phone pair / remove fail up front: no relay, no session reached.
	t.Setenv("DOP_PHONE_RELAY", "http://127.0.0.1:1")
	for name, run := range map[string]func() int{
		"pair":   func() int { return runPhonePair(nil) },
		"remove": func() int { return runPhoneRemove([]string{"some-phone"}) },
	} {
		er, ew, _ := os.Pipe()
		origErr := os.Stderr
		os.Stderr = ew
		rc := run()
		os.Stderr = origErr
		ew.Close()
		out, _ := io.ReadAll(er)
		er.Close()
		if rc != 1 || !strings.Contains(string(out), "run this in a terminal, or pass --passphrase-stdin") {
			t.Fatalf("phone %s without a TTY: rc %d, stderr %q", name, rc, out)
		}
	}
}
