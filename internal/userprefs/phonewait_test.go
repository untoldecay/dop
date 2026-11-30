package userprefs

import (
	"testing"
	"time"
)

func TestPhoneLocalWait(t *testing.T) {
	t.Setenv("DOP_PHONE_LOCAL_WAIT", "")
	if d := (Prefs{}).PhoneLocalWait(); d != 5*time.Minute {
		t.Fatalf("default %v", d)
	}
	if d := (Prefs{PhoneLocalWaitSeconds: 120}).PhoneLocalWait(); d != 2*time.Minute {
		t.Fatalf("pref %v", d)
	}
	if d := (Prefs{PhoneLocalWaitSeconds: 99999}).PhoneLocalWait(); d != PhoneLocalWaitMax {
		t.Fatalf("clamp %v", d)
	}
	for v, want := range map[string]time.Duration{"90s": 90 * time.Second, "45": 45 * time.Second, "0": 0, "-1m": 0, "junk": 2 * time.Minute} {
		t.Setenv("DOP_PHONE_LOCAL_WAIT", v)
		if d := (Prefs{PhoneLocalWaitSeconds: 120}).PhoneLocalWait(); d != want {
			t.Errorf("env %q: %v, want %v", v, d, want)
		}
	}
}
