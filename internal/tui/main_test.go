package tui

import (
	"os"
	"testing"
)

// The views' session guard asks the real admin session by default:
// tests must not depend on whether the developer is logged in.
func TestMain(m *testing.M) {
	sessionActive = func() bool { return true }
	os.Exit(m.Run())
}
