package dopcore

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/fray/dop/internal/phone"
)

func TestSSHPublicKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	a, err := SSHPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if !phone.SSHKeyLine(a) {
		t.Fatalf("not an ssh-ed25519 line: %q", a)
	}
	st, err := os.Stat(filepath.Join(home, ".ssh", "id_ed25519"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", st, err)
	}
	b, err := SSHPublicKey()
	if err != nil || a != b {
		t.Fatalf("second call made another key: %q vs %q (%v)", a, b, err)
	}
}
