// Approver host mode (dop-jhc). A session started by `dop approver-host
// run` holds an admin identity on an always-on server whose only job is
// to approve lease requests and remote claims that a paired phone
// signed. Such a session serves the key-using ops (sign, decrypt_vault,
// encrypt_vault) only to callers that present a ticket the daemon
// process issued itself:
//
//   - the process ticket, held in memory by the `approver-host run`
//     process for its own watcher (pull/merge, phone list, card
//     signatures);
//   - one-shot tickets, issued by the watcher right before it runs
//     `dop approve-remote … --device-decision FILE` (or `--reject` for a
//     phone's deny) after it verified the phone's signed answer, handed
//     to that child on an inherited pipe (never argv or the
//     environment), revoked as soon as the child exits.
//
// Everything else is refused, ticket or not: unwrap_portable (printing
// a portable bearer), approval_popup / approval_phones (local
// approvals), shell_trust / trust_context (trust caches), set_ttl and
// logout over the socket. status and keep_alive stay open.
//
// This is a guard against using a live session from a shell on the
// host; it is not a boundary against an attacker who already runs code
// as the host's user — that attacker can read the passphrase file and
// unwrap the admin key directly (docs/09-approver-host.md).

package admin

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrHostOnly is the refusal every non-approval op gets on an approver
// host session.
const ErrHostOnly = "approver host: this admin session only approves phone-signed lease requests and remote claims"

// NoExpiry is the idle / absolute TTL of an approver host session: it
// lives until the process stops.
const NoExpiry = 100 * 365 * 24 * time.Hour

// TicketFDEnv names the inherited file descriptor a child reads its
// one-shot ticket from.
const TicketFDEnv = "DOP_HOST_TICKET_FD"

var (
	ticketMu   sync.Mutex
	procTicket string
)

func init() { loadTicketFromFD() }

// loadTicketFromFD reads (and closes) the ticket pipe a parent approver
// host handed this process, so the fd never reaches grandchildren.
func loadTicketFromFD() {
	v := os.Getenv(TicketFDEnv)
	if v == "" {
		return
	}
	os.Unsetenv(TicketFDEnv)
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return
	}
	f := os.NewFile(uintptr(fd), "dop-host-ticket")
	if f == nil {
		return
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return
	}
	SetProcessTicket(strings.TrimSpace(string(b)))
}

// SetProcessTicket makes every Client in this process present t.
func SetProcessTicket(t string) {
	ticketMu.Lock()
	procTicket = t
	ticketMu.Unlock()
}

func processTicket() string {
	ticketMu.Lock()
	defer ticketMu.Unlock()
	return procTicket
}

// HasProcessTicket says whether this process got a ticket (it is the
// approver host itself, or a child it started for one approval).
func HasProcessTicket() bool { return processTicket() != "" }

func newTicket() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// HostTicket is the process ticket of an approver host session ("" for
// any other session). The `approver-host run` process keeps it in
// memory (SetProcessTicket) for its own watcher.
func (s *Session) HostTicket() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hostTicket
}

// HostMode reports whether this is an approver host session.
func (s *Session) HostMode() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hostMode
}

// IssueTicket returns a one-shot ticket valid for ttl (or until
// RevokeTicket). Only the daemon process can call it.
func (s *Session) IssueTicket(ttl time.Duration) string {
	t := newTicket()
	s.mu.Lock()
	if s.tickets == nil {
		s.tickets = map[string]time.Time{}
	}
	s.tickets[t] = s.now().Add(ttl)
	s.mu.Unlock()
	return t
}

// RevokeTicket ends a one-shot ticket.
func (s *Session) RevokeTicket(t string) {
	s.mu.Lock()
	delete(s.tickets, t)
	s.mu.Unlock()
}

// ticketOK checks a presented ticket under s.mu.
func (s *Session) ticketOK(t string) bool {
	if t == "" {
		return false
	}
	if s.hostTicket != "" && subtle.ConstantTimeCompare([]byte(t), []byte(s.hostTicket)) == 1 {
		return true
	}
	now := s.now()
	for k, exp := range s.tickets {
		if now.After(exp) {
			delete(s.tickets, k)
			continue
		}
		if subtle.ConstantTimeCompare([]byte(t), []byte(k)) == 1 {
			return true
		}
	}
	return false
}

// hostRefusal is "" when req may go on, else the error to send back.
func (s *Session) hostRefusal(req Request) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hostMode {
		return ""
	}
	switch req.Op {
	case OpStatus, OpKeepAlive:
		return ""
	case OpSign, OpDecryptVault, OpEncryptVault:
		if s.ticketOK(req.Ticket) {
			return ""
		}
		return ErrHostOnly + " (" + req.Op + " refused: no approval in progress)"
	default:
		return ErrHostOnly + " (" + req.Op + " refused)"
	}
}
