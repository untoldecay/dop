// Phone core (dpi-dds, dop-guv): the entry points the gomobile package
// (mobile/) calls in-process on the phone. The phone is an admin machine
// of its own: it joins with a PIN like any other, holds its own
// passphrase-wrapped admin key, and unlocks it only for the moment it
// answers a request (the app gates the passphrase behind Face ID).
//
// Nothing here is new policy: every answer goes through the same
// commands a Mac runs (`approve-remote --use … --device-decision`,
// `approve-remote --subject … --device-decision`, `--reject`), with the
// same checks — the phone's signed decision re-verified against the
// vault, the lease cap, protected-grant ownership.

package dopcli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fray/dop/internal/admin"
	"github.com/fray/dop/internal/approvalcard"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/remoteclaim"
	"github.com/fray/dop/internal/remoteuse"
)

// mobileMu serialises everything below: the commands share os.Stdin /
// os.Stdout / os.Stderr, which MobileRun swaps for pipes.
var mobileMu sync.Mutex

// mobileSession is the in-process admin session while a request is
// being answered; nil the rest of the time.
var mobileSession *admin.Session

// mobileAllowed are the only command shapes the phone runs: join, pull,
// push (an answer whose push failed is delivered by the next sync), the
// repo token, and answering requests. Everything else an admin can
// do (issue, edit, print keys) is not reachable from the app.
func mobileAllowed(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "approve-remote", "pull":
		return true
	case "push":
		return len(args) == 1 // never --force
	case "admin":
		return len(args) > 1 && (args[1] == "join" || args[1] == "status")
	case "vault":
		return len(args) > 1 && args[1] == "login"
	}
	return false
}

func mobileDispatch(args []string) int {
	switch args[0] {
	case "approve-remote":
		return runApproveRemote(args[1:])
	case "pull":
		return runPull(args[1:])
	case "push":
		return runPush(args[1:])
	case "admin":
		return runAdmin(args[1:])
	case "vault":
		return runVault(args[1:])
	}
	return 2
}

// MobileRun runs one allowed dop command in-process, feeding stdin and
// capturing what it prints. It returns the exit code and the output
// (stdout then stderr).
func MobileRun(args []string, stdin string) (int, string) {
	return MobileRunLines(args, stdin, nil)
}

// MobileRunLines is MobileRun with each output line also handed to
// onLine as it is printed (a join waits minutes for the Mac: the app
// shows where it is).
func MobileRunLines(args []string, stdin string, onLine func(string)) (int, string) {
	mobileMu.Lock()
	defer mobileMu.Unlock()
	return mobileRunLocked(args, stdin, onLine)
}

func mobileRunLocked(args []string, stdin string, onLine func(string)) (code int, output string) {
	if !mobileAllowed(args) {
		return 2, fmt.Sprintf("dop (phone): %q is not available on the phone", strings.Join(args, " "))
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return 1, err.Error()
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return 1, err.Error()
	}
	oldIn, oldOut, oldErr := os.Stdin, os.Stdout, os.Stderr
	os.Stdin, os.Stdout, os.Stderr = inR, outW, outW
	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		if onLine == nil {
			_, _ = io.Copy(&buf, outR)
			return
		}
		sc := bufio.NewScanner(outR)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			buf.WriteString(sc.Text() + "\n")
			onLine(sc.Text())
		}
		_, _ = io.Copy(&buf, outR)
	}()
	go func() { _, _ = io.WriteString(inW, stdin); inW.Close() }()
	defer func() {
		if r := recover(); r != nil {
			code = 1
			fmt.Fprintf(outW, "dop (phone): %v\n", r)
		}
		os.Stdin, os.Stdout, os.Stderr = oldIn, oldOut, oldErr
		outW.Close()
		<-done
		outR.Close()
		inR.Close()
		output = buf.String()
	}()
	code = mobileDispatch(args)
	return code, ""
}

// MobileUnlock starts the in-process admin session from the
// passphrase-wrapped key on disk. Commands find it on admin.SockPath
// (DOP_ADMIN_SOCK on the phone: the container path is too long for a
// unix socket). The session ends on MobileLock or after idle.
func MobileUnlock(passphrase string) error {
	mobileMu.Lock()
	defer mobileMu.Unlock()
	if mobileSession != nil {
		return nil
	}
	paths, err := config.Resolve()
	if err != nil {
		return err
	}
	keys, err := admin.LoadAndUnwrap(paths, passphrase)
	if err != nil {
		return err
	}
	s, err := admin.StartSession(admin.SessionOpts{
		Keys: keys, Paths: paths, SockPath: admin.SockPath(paths),
		IdleTTL: 2 * time.Minute, AbsTTL: 5 * time.Minute,
	})
	if err != nil {
		return err
	}
	mobileSession = s
	go func(s *admin.Session) {
		s.Wait()
		mobileMu.Lock()
		if mobileSession == s {
			mobileSession = nil
		}
		mobileMu.Unlock()
	}(s)
	return nil
}

// MobileLock ends the in-process session and wipes its keys.
func MobileLock() {
	mobileMu.Lock()
	s := mobileSession
	mobileSession = nil
	mobileMu.Unlock()
	if s != nil {
		s.Shutdown()
	}
}

// MobileQuestion is one pending request, ready to show: the same card a
// Mac's dialog and the phone relay carry.
type MobileQuestion struct {
	ID       string    `json:"id"`   // "lease:<request>" or "claim:<lookup>" — what the decision signs
	Kind     string    `json:"kind"` // "lease" | "remote-claim"
	Title    string    `json:"title"`
	Subject  string    `json:"subject"`
	Who      string    `json:"who"`
	Where    string    `json:"where"`
	Touches  string    `json:"touches,omitempty"`
	Options  []string  `json:"options,omitempty"` // lease durations; empty = approve / deny
	Default  int       `json:"default"`
	IssuedAt time.Time `json:"issued_at"`
	Expires  time.Time `json:"expires_at"`
}

// MobilePending lists the unanswered, unexpired lease requests and
// remote claims in the phone's vault copy (pull first). Grants are
// filled only while a session is open — listing never needs Face ID.
func MobilePending() ([]MobileQuestion, error) {
	mobileMu.Lock()
	defer mobileMu.Unlock()
	paths, err := config.Resolve()
	if err != nil {
		return nil, err
	}
	w := &approvalWatcher{paths: paths}
	if mobileSession != nil {
		w.touches = newApprovalWatcher(paths).touches
	}
	var out []MobileQuestion
	for _, q := range w.scan() {
		m := MobileQuestion{ID: q.id, Title: q.card.Title(), Subject: q.card.Subject, Who: q.card.Who,
			Where: q.card.Where, Touches: q.card.Touches, Default: q.card.Default, Expires: q.card.Expires}
		if q.lease {
			m.Kind = "lease"
			m.Options = append(m.Options, approvalcard.LeaseDurations...)
		} else {
			m.Kind = "remote-claim"
		}
		m.IssuedAt = mobileIssuedAt(paths, q.id)
		out = append(out, m)
	}
	return out, nil
}

// mobileIssuedAt is the request's own time: the phone signs it in its
// decision and approve-remote checks it against the vault.
func mobileIssuedAt(paths *config.Paths, id string) time.Time {
	kind, ref, _ := strings.Cut(id, ":")
	switch kind {
	case "lease":
		if r, err := findLeaseRequest(paths, ref); err == nil {
			return r.RequestedAt
		}
	case "claim":
		if c, err := findRemoteClaim(paths, ref); err == nil {
			return c.RequestedAt
		}
	}
	return time.Time{}
}

// MobileAnswer answers one question with the phone's signed decision
// (the JSON the app signs with its Secure Enclave key, as for the
// relay). approve=false rejects it; no decision is needed for that.
// The session must be open (MobileUnlock) for an approval.
func MobileAnswer(id string, approve bool, decisionJSON string) (string, error) {
	mobileMu.Lock()
	defer mobileMu.Unlock()
	paths, err := config.Resolve()
	if err != nil {
		return "", err
	}
	kind, ref, ok := strings.Cut(id, ":")
	if !ok || ref == "" {
		return "", fmt.Errorf("bad question id %q", id)
	}
	var args []string
	switch kind {
	case "lease":
		args = []string{"approve-remote", "--use", ref}
	case "claim":
		c, err := findRemoteClaim(paths, ref)
		if err != nil {
			return "", err
		}
		args = []string{"approve-remote", "--subject", c.Subject}
	default:
		return "", fmt.Errorf("bad question id %q", id)
	}
	if !approve {
		args = append(args, "--reject")
	} else {
		if mobileSession == nil {
			return "", errors.New("locked: unlock before approving")
		}
		var probe struct {
			RequestID string `json:"request_id"`
		}
		if err := json.Unmarshal([]byte(decisionJSON), &probe); err != nil {
			return "", fmt.Errorf("decision: %w", err)
		}
		if probe.RequestID != id {
			return "", fmt.Errorf("decision is for %q, not %q", probe.RequestID, id)
		}
		f, err := os.CreateTemp(paths.Root, "decision-*.json")
		if err != nil {
			return "", err
		}
		defer os.Remove(f.Name())
		if _, err := f.WriteString(decisionJSON); err != nil {
			f.Close()
			return "", err
		}
		f.Close()
		if kind == "lease" {
			var d struct {
				Choice string `json:"choice"`
			}
			_ = json.Unmarshal([]byte(decisionJSON), &d)
			if d.Choice != "" {
				args = append(args, "--lease", d.Choice)
			}
		}
		args = append(args, "--device-decision", f.Name())
	}
	code, out := mobileRunLocked(args, "", nil)
	if code != 0 {
		return out, fmt.Errorf("%s", lastLine(out))
	}
	return out, nil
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

func findLeaseRequest(paths *config.Paths, id string) (*remoteuse.Request, error) {
	reqs, err := remoteuse.ListRequests(paths)
	if err != nil {
		return nil, err
	}
	for _, r := range reqs {
		if r.RequestID == id {
			return r, nil
		}
	}
	return nil, fmt.Errorf("no pending lease request %s", id)
}

func findRemoteClaim(paths *config.Paths, lookupID string) (*remoteclaim.Request, error) {
	all, err := remoteclaim.List(paths)
	if err != nil {
		return nil, err
	}
	for _, c := range all {
		if c.LookupID == lookupID {
			return c, nil
		}
	}
	return nil, fmt.Errorf("no pending remote claim %s", lookupID)
}
