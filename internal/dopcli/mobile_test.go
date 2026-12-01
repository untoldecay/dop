package dopcli

import "testing"

// The phone core runs only join, pull, the repo token and answering
// requests: every other admin command stays on a Mac (dpi-dds).
func TestMobileAllowed(t *testing.T) {
	ok := [][]string{
		{"approve-remote", "--use", "x"}, {"pull"}, {"push"}, {"admin", "join"}, {"admin", "status"}, {"vault", "login", "github.com"},
	}
	no := [][]string{
		{}, {"token", "issue"}, {"use", "x"}, {"admin"}, {"admin", "login"}, {"admin", "logout"}, {"admin", "export"},
		{"vault", "edit"}, {"integration", "add"}, {"grant", "add"}, {"team", "invite"}, {"phone", "pair"}, {"exec"}, {"env"}, {"push", "--force"},
	}
	for _, a := range ok {
		if !mobileAllowed(a) {
			t.Errorf("%v should be allowed", a)
		}
	}
	for _, a := range no {
		if mobileAllowed(a) {
			t.Errorf("%v must not be allowed", a)
		}
	}
	if code, out := MobileRun([]string{"token", "issue", "--name", "x"}, ""); code != 2 || out == "" {
		t.Fatalf("token issue ran on the phone path: %d %q", code, out)
	}
}
