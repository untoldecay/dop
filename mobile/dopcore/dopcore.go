// Package dopcore is dop's core for the phone app (gomobile bind →
// DopCore.xcframework, dpi-dds). The phone joins a vault as an admin
// machine of its own and answers lease requests and remote claims while
// every Mac is off: no server holds a key.
//
// The app owns the secrets: it generates the admin passphrase, keeps it
// in the Keychain behind a Face ID Secure Enclave key, and hands it to
// Unlock only for the moment it answers. Go keeps the passphrase-wrapped
// admin key on disk (like every dop install) and never stores the
// passphrase.
//
// gomobile exports strings, bools, errors: lists travel as JSON.
package dopcore

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fray/dop/internal/admin"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/dopcli"
	"github.com/fray/dop/internal/version"
	"golang.org/x/crypto/ssh"
)

// Setup points dop at the app's own folder. home is where dop keeps its
// files (vault clone, wrapped admin key, audit log); sock is a short path
// for the in-process session socket (unix sockets cap at 104 bytes). Call
// once, before anything else.
func Setup(home, sock string) error {
	if home == "" || sock == "" {
		return errors.New("dopcore: home and sock are required")
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		return err
	}
	for k, v := range map[string]string{
		"DOP_HOME":            home,
		"HOME":                home,
		"DOP_ADMIN_SOCK":      sock,
		"DOP_NO_KEYCHAIN":     "1", // the app keeps the secrets; dop uses its file key
		"DOP_ALLOW_FILE_KEYS": "1",
		"DOP_NO_TUI":          "1",
		"DOP_NO_POPUP":        "1",
		"DOP_NO_NOTIFY":       "1",
		"DOP_NO_WATCH":        "1",
	} {
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return nil
}

// SSHPublicKey returns the phone's SSH key for the vault repo, making it
// on first use (<home>/.ssh/id_ed25519, unencrypted, 0600: the file sits
// in the app's sandbox, and dop's git reads it there). The Mac adds the
// public line as a deploy key of the vault repo during pairing
// (PROTOCOL §10, dop-4rd). Line: "ssh-ed25519 AAAA… dop-phone".
func SSHPublicKey() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".ssh")
	path := filepath.Join(dir, "id_ed25519")
	if raw, err := os.ReadFile(path); err == nil {
		k, err := ssh.ParsePrivateKey(raw)
		if err != nil {
			return "", fmt.Errorf("dopcore: %s: %w", path, err)
		}
		return authorizedLine(k.PublicKey()), nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "dop-phone")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return "", err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return "", err
	}
	return authorizedLine(signer.PublicKey()), nil
}

func authorizedLine(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " dop-phone"
}

// Version is the dop version this core was built from.
func Version() string { return version.Version }

// IsAdmin reports whether this phone has joined a vault as an admin.
func IsAdmin() bool {
	paths, err := config.Resolve()
	return err == nil && admin.KeyFileExists(paths)
}

// SaveRepoToken stores the git token the phone uses for the vault repo
// (a token scoped to that repo). host is the forge, e.g. "github.com".
func SaveRepoToken(host, token string) error {
	return run(token, "vault", "login", host)
}

// Join joins the vault at vaultURL as a new admin machine with the PIN
// from `dop team invite --kind device` on a Mac, and waits for the Mac to
// approve (up to timeout, e.g. "30m"). passphrase protects the new admin
// key; approval is this machine's approval passphrase (the app uses
// --device-decision, but dop requires one to exist). Blocks: call it off
// the main thread. Returns what dop printed.
func Join(vaultURL, pin, passphrase, approval, timeout string, progress Progress) (string, error) {
	if timeout == "" {
		timeout = "30m"
	}
	var onLine func(string)
	if progress != nil {
		onLine = progress.Line
	}
	code, out := dopcli.MobileRunLines([]string{"admin", "join", "--passphrase-stdin", "--timeout", timeout, vaultURL, pin},
		passphrase+"\n"+approval+"\n"+passphrase+"\n", onLine)
	if code != 0 {
		return out, errors.New(lastLine(out))
	}
	return out, nil
}

// Progress receives dop's output line by line while a long call runs.
type Progress interface {
	Line(line string)
}

// Pull brings the phone's vault copy up to date, then pushes anything
// the phone answered that did not reach the repo yet (a push that failed
// on a bad network). An error means the phone is not in sync.
func Pull() error {
	if err := run("", "pull"); err != nil {
		return err
	}
	return run("", "push")
}

// Unlock opens the in-process admin session with the passphrase. It
// closes itself after 2 minutes idle (5 at most); call Lock when done.
func Unlock(passphrase string) error { return dopcli.MobileUnlock(passphrase) }

// Lock ends the session and wipes the keys from memory.
func Lock() { dopcli.MobileLock() }

// PendingJSON is the list of unanswered requests as JSON
// ([]{id, kind, title, subject, who, where, touches, options, default,
// issued_at, expires_at}). Call Pull first.
func PendingJSON() (string, error) {
	qs, err := dopcli.MobilePending()
	if err != nil {
		return "", err
	}
	if qs == nil {
		qs = []dopcli.MobileQuestion{}
	}
	b, err := json.Marshal(qs)
	return string(b), err
}

// Approve answers a request with the phone's signed decision (the JSON
// the app signs with its Secure Enclave key; request_id must be id).
// The session must be unlocked. Returns what dop printed.
func Approve(id, decisionJSON string) (string, error) {
	return dopcli.MobileAnswer(id, true, decisionJSON)
}

// Reject drops a request; the asking server is told it was refused.
func Reject(id string) (string, error) {
	return dopcli.MobileAnswer(id, false, "")
}

func run(stdin string, args ...string) error {
	code, out := dopcli.MobileRun(args, stdin)
	if code != 0 {
		return errors.New(lastLine(out))
	}
	return nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		return s[i+1:]
	}
	if s == "" {
		return "failed"
	}
	return s
}
