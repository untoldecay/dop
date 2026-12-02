package dopcli

import (
	"testing"

	"github.com/fray/dop/internal/phone"
)

func TestGithubRepo(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/untoldecay/dop-vault-test":     "untoldecay/dop-vault-test",
		"https://github.com/untoldecay/dop-vault-test.git": "untoldecay/dop-vault-test",
		"git@github.com:o/r.git":                           "o/r",
		"ssh://git@github.com/o/r":                         "o/r",
		"https://gitlab.com/o/r":                           "",
		"file:///tmp/bare":                                 "",
		"https://github.com/o/r/extra":                     "",
	} {
		o, r, ok := githubRepo(in)
		got := ""
		if ok {
			got = o + "/" + r
		}
		if got != want {
			t.Errorf("githubRepo(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSSHKeyLine(t *testing.T) {
	good := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBk4bP0N5x0Zr1Z7Q3r0n9t8p8r6Q2m2qk8Yg5Qy9w2T dop-phone"
	if !phone.SSHKeyLine(good) {
		t.Fatal("valid key refused")
	}
	for _, bad := range []string{"", "ssh-rsa AAAA", good + "\nssh-ed25519 AAAA", "ssh-ed25519 !!!", "ssh-ed25519 AAAA a b"} {
		if phone.SSHKeyLine(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}
