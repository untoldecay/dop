package dopcli

// Integration seam for dop-ios/scripts/e2e-real-relay.sh (dpi-btk.4): the
// real approval watcher (pull, scan, phone bridge, approve-remote) driven
// tick by tick against a live relay, with a phone answering out of
// process. No daemon runs the watcher and no dialog is shown: the prompt
// seam always fails, so only the phone path can act. Skipped unless
// DOP_REAL_RELAY_URL is set; the caller provides a sandbox HOME with an
// unlocked admin session and a phone paired on that relay.
//
//   DOP_REAL_RELAY_URL     the relay base URL the phone was paired on
//   DOP_BIN                the dop binary approve-remote runs from
//   DOP_REAL_RELAY_MODE    phone (default) | elsewhere | forge
//   DOP_REAL_RELAY_REQ     question id: lease:<request id> | claim:<lookup id>
//   DOP_REAL_RELAY_EXPECT  phone mode: substring of the bridge outcome
//                          ("approved 30m", "denied")
//   DOP_REAL_RELAY_READY   elsewhere mode: file written once the card is
//                          in the phone's inbox

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/fray/dop/internal/approvalcard"
	"github.com/fray/dop/internal/approvalprompt"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/phone"
	"github.com/fray/dop/internal/vault"
)

func TestRealRelayWatcher(t *testing.T) {
	relayURL := strings.TrimRight(os.Getenv("DOP_REAL_RELAY_URL"), "/")
	if relayURL == "" {
		t.Skip("DOP_REAL_RELAY_URL not set (run from dop-ios/scripts/e2e-real-relay.sh)")
	}
	paths, err := config.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	w := newApprovalWatcher(paths)
	phones := w.phone.phones()
	if len(phones) == 0 {
		t.Fatal("no paired phone (or no admin session)")
	}
	for id, p := range phones {
		if strings.TrimRight(p.RelayURL, "/") != relayURL {
			t.Fatalf("phone %s is paired on %s, not %s", id, p.RelayURL, relayURL)
		}
	}
	mode := os.Getenv("DOP_REAL_RELAY_MODE")
	if mode == "forge" {
		forgeCards(t, phones)
		return
	}

	dopBin := os.Getenv("DOP_BIN")
	want := os.Getenv("DOP_REAL_RELAY_REQ")
	if dopBin == "" || want == "" {
		t.Fatal("DOP_BIN and DOP_REAL_RELAY_REQ are required")
	}
	w.notify = nil
	w.prompt = func(context.Context, approvalcard.Card, bool) (approvalprompt.Result, error) {
		return approvalprompt.Result{}, errors.New("no dialog in the real-relay test")
	}
	// The production run execs os.Executable() — here that is the test
	// binary, so run the real dop instead (same env as the daemon's).
	w.run = func(args []string, stdin string) error {
		cmd := exec.Command(dopBin, args...)
		cmd.Env = append(os.Environ(), "DOP_NO_TUI=1", "DOP_NO_POPUP=1")
		cmd.Stdin = strings.NewReader(stdin + "\n")
		var stderr strings.Builder
		cmd.Stderr = &stderr
		err := cmd.Run()
		t.Logf("ran dop %s → %v %s", strings.Join(redactArgs(args), " "), err, strings.TrimSpace(stderr.String()))
		if err != nil {
			return fmt.Errorf("%s", strings.TrimSpace(stderr.String()))
		}
		return nil
	}

	forwarded := func() bool {
		w.phone.mu.Lock()
		defer w.phone.mu.Unlock()
		for k := range w.phone.fwd {
			if strings.HasPrefix(k, want+" ") {
				return true
			}
		}
		return false
	}
	isOpen := func() bool {
		for _, q := range w.scan() {
			if q.id == want {
				return true
			}
		}
		return false
	}

	deadline := time.Now().Add(envDuration("DOP_REAL_RELAY_TIMEOUT", 90*time.Second))
	seenOpen, sentReady := false, false
	for {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: open=%v forwarded=%v bridge=%q", isOpen(), forwarded(), w.phone.status())
		}
		w.tick()
		if isOpen() {
			seenOpen = true
		}
		if forwarded() && !sentReady {
			t.Logf("card for %s is in the phone inbox", want)
			if f := os.Getenv("DOP_REAL_RELAY_READY"); f != "" {
				if err := os.WriteFile(f, []byte("ok\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			sentReady = true
		}
		if seenOpen && sentReady && !isOpen() {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	// One more tick: a card for a question that is no longer open is
	// taken back from the relay.
	w.tick()
	last := w.phone.status()
	t.Logf("bridge: %q", last)
	switch mode {
	case "", "phone":
		if exp := os.Getenv("DOP_REAL_RELAY_EXPECT"); !strings.Contains(last, "phone "+exp) {
			t.Fatalf("bridge outcome %q, want %q", last, exp)
		}
	case "elsewhere":
		if strings.Contains(last, "phone approved") || strings.Contains(last, "phone denied") {
			t.Fatalf("the phone path acted on a question answered elsewhere: %q", last)
		}
	default:
		t.Fatalf("unknown DOP_REAL_RELAY_MODE %q", mode)
	}
	if forwarded() {
		t.Fatal("the forward is still held after the question closed")
	}
}

// forgeCards posts, with the real inbox token, a card the phone must
// drop: signed by an admin key the phone was never given at pairing.
func forgeCards(t *testing.T, phones map[string]vault.Phone) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer := &cardSigner{pub: pub, sign: func(m []byte) ([]byte, error) { return ed25519.Sign(priv, m), nil }}
	now := time.Now()
	for id, p := range phones {
		card := phone.Card{V: 1, RequestID: "lease:forged", Kind: "test", Title: "Test", Subject: "forged", Options: []string{},
			Risk: "routine", Nonce: phone.NewNonce(), IssuedAt: phone.FormatTime(now), ExpiresAt: phone.FormatTime(now.Add(10 * time.Minute)), Vault: "forged"}
		itemID, err := forwardCard(context.Background(), id, p, card, signer)
		if err != nil {
			t.Fatalf("post forged card to %s: %v", id, err)
		}
		t.Logf("forged item %s posted to %s", itemID, id)
		fmt.Printf("forged_item %s\n", itemID)
	}
}

func redactArgs(args []string) []string {
	out := append([]string(nil), args...)
	for i := range out {
		if i > 0 && out[i-1] == "--device-decision" {
			out[i] = "<file>"
		}
	}
	return out
}
