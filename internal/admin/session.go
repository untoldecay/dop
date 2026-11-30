// Session runs inside the admin daemon process. It owns the unwrapped
// keys and serves RPCs over a unix socket until TTL expiry or explicit
// logout.
//
// TTL semantics:
//   - idleTTL: time since last activity. Reset on every non-status RPC.
//   - absTTL:  wall-clock time since session started. Not reset.
//   - Session exits when either exceeds its limit.

package admin

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fray/dop/internal/approval"
	"github.com/fray/dop/internal/approvalcard"
	"github.com/fray/dop/internal/approvalprompt"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/sopsfile"
	"github.com/fray/dop/internal/version"
)

// Default TTLs. Overridable at Session creation.
const (
	DefaultIdleTTL = 15 * time.Minute
	DefaultAbsTTL  = 60 * time.Minute
)

// Session holds the unwrapped admin keys and serves RPCs on a unix socket.
// A single instance corresponds to one `dop admin login`.
type Session struct {
	keys     *Keys
	sockPath string
	listener net.Listener
	// v1.14.0-rc4 — Paths let the daemon reach the approval.hash
	// without a round-trip through the client. Needed for the
	// local-popup approval RPC.
	paths *config.Paths

	idleTTL time.Duration
	absTTL  time.Duration

	mu           sync.Mutex
	startedAt    time.Time
	lastActivity time.Time
	watcherState string

	// v1.14.0-rc6 — shell trust cache (legacy; kept for one-release
	// backward-compat with CLIs that still send OpShellTrust).
	trustedShells map[string]bool
	// v1.14.0-rc6i — trust-context grant store. Supersedes trustedShells.
	// Key is "<ContextKind>:<ContextValue>:<Subject>" (built by the
	// CLI-side resolver in internal/sessiontrust). Each grant carries
	// metadata so `dop trust list` can show the operator which contexts
	// are approved and when they'll idle-expire. Protected by `mu`.
	trustGrants map[string]trustGrant

	done chan struct{}

	// Optional: nowFn overrides time.Now for tests.
	nowFn func() time.Time

	// dop-1rj — local questions also go to paired phones (nil = off);
	// prompt is the dialog (nil = approvalprompt.AskCard).
	phones PhoneForwarder
	prompt func(context.Context, approvalprompt.Question) (approvalprompt.Result, error)

	// dop-jhc — approver host mode (hostmode.go): key ops need a ticket
	// this process issued; everything else is refused.
	hostMode   bool
	hostTicket string
	tickets    map[string]time.Time
}

// SessionOpts configures StartSession.
type SessionOpts struct {
	Keys     *Keys
	Paths    *config.Paths // v1.14.0-rc4 — enables local approval popup
	SockPath string        // path to unix socket to create
	IdleTTL  time.Duration // default 15min
	AbsTTL   time.Duration // default 60min
	NowFn    func() time.Time
	// Prompt replaces the native dialog (tests). nil = approvalprompt.AskCard.
	Prompt func(context.Context, approvalprompt.Question) (approvalprompt.Result, error)
	// HostMode (dop-jhc) starts an approver host session (hostmode.go)
	// from the first request on.
	HostMode bool
}

// StartSession creates the unix socket, begins accepting connections, and
// returns a Session. The caller is responsible for calling Session.Wait
// (or Session.Shutdown) to reap it.
func StartSession(opts SessionOpts) (*Session, error) {
	if opts.Keys == nil {
		return nil, errors.New("session: keys required")
	}
	if opts.SockPath == "" {
		return nil, errors.New("session: sock path required")
	}
	if opts.IdleTTL <= 0 {
		opts.IdleTTL = DefaultIdleTTL
	}
	if opts.AbsTTL <= 0 {
		opts.AbsTTL = DefaultAbsTTL
	}
	// Ensure parent dir exists with restrictive mode.
	if err := os.MkdirAll(filepath.Dir(opts.SockPath), 0o700); err != nil {
		return nil, err
	}
	// If a stale socket exists (previous daemon crash), remove it.
	// This is best-effort — a real running daemon on this path would
	// still accept, and Listen below would fail then.
	_ = os.Remove(opts.SockPath)

	lst, err := net.Listen("unix", opts.SockPath)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	if err := os.Chmod(opts.SockPath, 0o600); err != nil {
		lst.Close()
		return nil, err
	}
	now := time.Now()
	if opts.NowFn != nil {
		now = opts.NowFn()
	}
	s := &Session{
		keys:          opts.Keys,
		paths:         opts.Paths,
		sockPath:      opts.SockPath,
		listener:      lst,
		idleTTL:       opts.IdleTTL,
		absTTL:        opts.AbsTTL,
		startedAt:     now,
		lastActivity:  now,
		trustedShells: map[string]bool{},
		trustGrants:   map[string]trustGrant{},
		done:          make(chan struct{}),
		nowFn:         opts.NowFn,
		prompt:        opts.Prompt,
	}
	if opts.HostMode {
		s.hostMode, s.hostTicket, s.tickets = true, newTicket(), map[string]time.Time{}
	}
	go s.acceptLoop()
	go s.ttlLoop()
	return s, nil
}

func (s *Session) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

// Wait blocks until the session shuts down.
func (s *Session) Wait() {
	<-s.done
}

// Shutdown is idempotent — safe to call multiple times.
func (s *Session) Shutdown() {
	select {
	case <-s.done:
		return
	default:
	}
	close(s.done)
	if s.listener != nil {
		s.listener.Close()
	}
	os.Remove(s.sockPath)
	// Zero out the key material in memory best-effort. Go doesn't
	// guarantee this survives GC, but it's better than leaving it.
	if s.keys != nil {
		for i := range s.keys.Ed25519 {
			s.keys.Ed25519[i] = 0
		}
		s.keys = nil
	}
}

func (s *Session) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			// Listener closed → shutdown.
			return
		}
		go s.handleConn(conn)
	}
}

func (s *Session) ttlLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			s.mu.Lock()
			idleFor := s.now().Sub(s.lastActivity)
			absFor := s.now().Sub(s.startedAt)
			expired := idleFor > s.idleTTL || absFor > s.absTTL
			s.mu.Unlock()
			if expired {
				s.Shutdown()
				return
			}
		}
	}
}

func (s *Session) handleConn(conn net.Conn) {
	defer conn.Close()
	// Verify the peer runs as the same uid as this daemon. The socket
	// is already mode 0600 in a 0700 directory, but peer-cred adds
	// defense against fd inheritance, race conditions, and any
	// non-obvious path a different-uid process might reach the socket.
	if uid, err := peerUID(conn); err != nil {
		WriteMessage(conn, Response{Error: "peer-cred: " + err.Error()})
		return
	} else if uid != uint32(os.Geteuid()) {
		WriteMessage(conn, Response{Error: "peer uid mismatch"})
		return
	}
	// Enforce per-connection read timeout — the client should send its
	// request promptly.
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	var req Request
	if err := ReadMessage(conn, &req); err != nil {
		WriteMessage(conn, Response{Error: "read: " + err.Error()})
		return
	}
	conn.SetReadDeadline(time.Time{})
	resp := s.dispatch(req)
	WriteMessage(conn, resp)
}

func (s *Session) dispatch(req Request) Response {
	if why := s.hostRefusal(req); why != "" {
		return Response{Error: why}
	}
	switch req.Op {
	case OpStatus:
		return s.opStatus()
	case OpKeepAlive:
		s.bumpActivity()
		return okResp(nil)
	case OpLogout:
		// Send OK then shut down after the response has flushed.
		go func() {
			time.Sleep(50 * time.Millisecond)
			s.Shutdown()
		}()
		return okResp(nil)
	case OpSign:
		return s.opSign(req.Data)
	case OpDecryptVault:
		return s.opDecryptVault(req.Data)
	case OpEncryptVault:
		return s.opEncryptVault(req.Data)
	case OpUnwrapPortable:
		return s.opUnwrapPortable(req.Data)
	case OpApprovalPopup:
		return s.opApprovalPopup(req.Data)
	case OpApprovalPhones:
		return s.opApprovalPhones(req.Data)
	case OpShellTrust:
		return s.opShellTrust(req.Data)
	case OpTrustContext:
		return s.opTrustContext(req.Data)
	case OpSetTTL:
		return s.opSetTTL(req.Data)
	default:
		return Response{Error: "unknown op: " + req.Op}
	}
}

func (s *Session) bumpActivity() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastActivity = s.now()
}

// SetWatcherState records what `dop admin status` says about the
// approval watcher ("on" or "off: <reason>").
func (s *Session) SetWatcherState(state string) {
	s.mu.Lock()
	s.watcherState = state
	s.mu.Unlock()
}

func (s *Session) opStatus() Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Status is read-only; deliberately does NOT bump activity so
	// polling doesn't extend a session forever.
	pk := ""
	rec := ""
	if s.keys != nil {
		pk = s.keys.AdminPubkey()
		rec = s.keys.Age.Recipient().String()
	}
	data, _ := json.Marshal(StatusResp{
		Unlocked:         s.keys != nil,
		AdminPubkey:      pk,
		AgeRecipient:     rec,
		IdleTTLSeconds:   int64(s.idleTTL.Seconds()),
		AbsTTLSeconds:    int64(s.absTTL.Seconds()),
		StartedAtUnix:    s.startedAt.Unix(),
		LastActivityUnix: s.lastActivity.Unix(),
		Version:          version.Short(),
		Watcher:          s.watcherState,
		HostMode:         s.hostMode,
	})
	return okResp(data)
}

func (s *Session) opSign(payload []byte) Response {
	var req SignReq
	if err := json.Unmarshal(payload, &req); err != nil {
		return Response{Error: "sign: bad payload: " + err.Error()}
	}
	data, err := hex.DecodeString(req.DataHex)
	if err != nil {
		return Response{Error: "sign: hex: " + err.Error()}
	}
	s.mu.Lock()
	if s.keys == nil {
		s.mu.Unlock()
		return Response{Error: "sign: session locked"}
	}
	sig := ed25519.Sign(s.keys.Ed25519, data)
	s.mu.Unlock()
	s.bumpActivity()
	body, _ := json.Marshal(SignResp{SigHex: hex.EncodeToString(sig)})
	return okResp(body)
}

// opDecryptVault — Phase 3. Reads the encrypted vault file and returns
// the plaintext. Uses the daemon's age key (never leaves the process).
func (s *Session) opDecryptVault(payload []byte) Response {
	var req DecryptVaultReq
	if err := json.Unmarshal(payload, &req); err != nil {
		return Response{Error: "decrypt_vault: bad payload"}
	}
	s.mu.Lock()
	if s.keys == nil {
		s.mu.Unlock()
		return Response{Error: "decrypt_vault: session locked"}
	}
	id := s.keys.Age
	s.mu.Unlock()

	var plain []byte
	var err error
	if useSopsBinary() {
		plain, err = sopsBinaryDecrypt(req.VaultPath, id)
	} else {
		var raw []byte
		if raw, err = os.ReadFile(req.VaultPath); err == nil {
			plain, err = sopsfile.Decrypt(raw, id)
		}
		if err != nil {
			err = fmt.Errorf("sops decrypt: %w", err)
		}
	}
	if err != nil {
		return Response{Error: err.Error()}
	}
	s.bumpActivity()
	body, _ := json.Marshal(DecryptVaultResp{PlaintextB64: base64.StdEncoding.EncodeToString(plain)})
	return okResp(body)
}

func (s *Session) opEncryptVault(payload []byte) Response {
	var req EncryptVaultReq
	if err := json.Unmarshal(payload, &req); err != nil {
		return Response{Error: "encrypt_vault: bad payload"}
	}
	plaintext, err := base64.StdEncoding.DecodeString(req.PlaintextB64)
	if err != nil {
		return Response{Error: "encrypt_vault: bad base64"}
	}
	if req.AgeRecipient == "" {
		return Response{Error: "encrypt_vault: recipient required"}
	}
	if useSopsBinary() {
		if err := sopsBinaryEncrypt(req.VaultPath, plaintext, req.AgeRecipient); err != nil {
			return Response{Error: err.Error()}
		}
	} else {
		enc, err := sopsfile.Encrypt(plaintext, strings.Split(req.AgeRecipient, ","))
		if err != nil {
			return Response{Error: "sops encrypt: " + err.Error()}
		}
		if err := writeFileAtomic(req.VaultPath, enc, 0o644); err != nil {
			return Response{Error: "sops encrypt: " + err.Error()}
		}
	}
	s.bumpActivity()
	return okResp(nil)
}

// opUnwrapPortable — v1.14.0-rc1. Decrypts a bearer value that was
// stashed at `token issue --portable` time (wrapped to the
// admin's own age recipient). Used by `dop use <subject>` to retrieve
// the bearer so the shell can set DOP_TOKEN.
//
// Only works while the session is unlocked (the age identity lives
// in s.keys.Age, same as DecryptVault). Returns the plaintext bearer
// as base64 so JSON stays binary-safe, mirroring DecryptVaultResp.
func (s *Session) opUnwrapPortable(payload []byte) Response {
	var req UnwrapPortableReq
	if err := json.Unmarshal(payload, &req); err != nil {
		return Response{Error: "unwrap_portable: bad payload"}
	}
	if req.CiphertextB64 == "" {
		return Response{Error: "unwrap_portable: ciphertext_b64 required"}
	}
	s.mu.Lock()
	if s.keys == nil {
		s.mu.Unlock()
		return Response{Error: "unwrap_portable: session locked"}
	}
	id := s.keys.Age
	s.mu.Unlock()
	plaintext, err := UnwrapWithIdentity(req.CiphertextB64, id)
	if err != nil {
		return Response{Error: "unwrap_portable: " + err.Error()}
	}
	s.bumpActivity()
	body, _ := json.Marshal(UnwrapPortableResp{
		PlaintextB64: base64.StdEncoding.EncodeToString(plaintext),
	})
	return okResp(body)
}

// opSetTTL replaces both TTLs under the mutex. Reached only through
// handleConn, so the same peer-uid check as every other op applies.
func (s *Session) opSetTTL(payload []byte) Response {
	var req SetTTLReq
	if err := json.Unmarshal(payload, &req); err != nil {
		return Response{Error: "set_ttl: bad payload"}
	}
	const maxSec = math.MaxInt64 / int64(time.Second)
	if req.IdleTTLSeconds <= 0 || req.AbsTTLSeconds <= 0 || req.IdleTTLSeconds > maxSec || req.AbsTTLSeconds > maxSec {
		return Response{Error: "set_ttl: ttl out of range"}
	}
	s.mu.Lock()
	s.idleTTL = time.Duration(req.IdleTTLSeconds) * time.Second
	s.absTTL = time.Duration(req.AbsTTLSeconds) * time.Second
	s.mu.Unlock()
	return okResp(nil)
}

func okResp(data []byte) Response {
	return Response{OK: true, Data: data}
}

// opApprovalPopup — v1.14.0-rc4. Daemon-side handler for the local
// approval fast-path. Opens a native OS dialog (osascript on darwin),
// collects the typed passphrase, verifies against approval.hash, and
// returns the decision. Supports:
//   - approved: Approve clicked + passphrase verified
//   - denied: Deny / Cancel clicked
//   - timeout: dialog closed by its "giving up after" clause
//   - unsupported: platform without a native dialog OR
//     DOP_NO_POPUP=1 — caller falls back to tunnel+phone
//
// The typed passphrase lives only inside this handler's stack frame
// for the ~1 ms it takes to run Verify + zero it. Never written to disk,
// never passed through the socket to the caller.
func (s *Session) opApprovalPopup(payload []byte) Response {
	var req ApprovalPopupReq
	if err := json.Unmarshal(payload, &req); err != nil {
		return Response{Error: "approval_popup: bad payload"}
	}
	s.mu.Lock()
	if s.keys == nil {
		s.mu.Unlock()
		return Response{Error: "approval_popup: session locked"}
	}
	paths := s.paths
	s.mu.Unlock()
	// DOP_NO_POPUP escape hatch for headless CI running on macOS where
	// osascript would still succeed but there's no human to click.
	// Paired phones (dop-1rj) may still answer an eligible question.
	noWindow := os.Getenv("DOP_NO_POPUP") == "1"
	s.mu.Lock()
	phones := s.phones.Ask != nil && PhoneEligible(req.Kind)
	s.mu.Unlock()
	if noWindow && !phones {
		body, _ := json.Marshal(ApprovalPopupResp{Decision: "unsupported", Reason: "DOP_NO_POPUP=1"})
		return okResp(body)
	}
	card := approvalcard.Card{Kind: approvalcard.KindOf(req.Kind), Subject: req.Subject}
	body := req.PromptText
	if body == "" {
		body = fmt.Sprintf("Approve %s for %q?", req.Kind, req.Subject)
	}
	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	var phoneCard *approvalcard.Card
	if phones {
		pc := card
		if req.Card != nil {
			pc = *req.Card
			pc.Kind, pc.Subject = card.Kind, card.Subject
		}
		pc.Options, pc.Default = nil, 0 // these kinds are plain approve / deny
		phoneCard = &pc
	}
	res, byPhone, err := s.askBoth(approvalprompt.Question{Card: card, Body: body, Timeout: timeout}, phoneCard, noWindow)
	if byPhone != nil {
		// The phone's verified signature stands in for the passphrase:
		// pairing took it, and the answer matched the card sent.
		d := "denied"
		if byPhone.Approved {
			d = "approved"
			s.bumpActivity()
		}
		out, _ := json.Marshal(ApprovalPopupResp{Decision: d, Via: "phone", DeviceID: byPhone.DeviceID})
		return okResp(out)
	}
	if err != nil {
		if errors.Is(err, approvalprompt.ErrUnsupported) {
			reason := err.Error()
			if noWindow {
				reason = "DOP_NO_POPUP=1"
			}
			out, _ := json.Marshal(ApprovalPopupResp{Decision: "unsupported", Reason: reason})
			return okResp(out)
		}
		return Response{Error: "approval_popup: " + err.Error()}
	}
	switch {
	case res.Timeout:
		out, _ := json.Marshal(ApprovalPopupResp{Decision: "timeout"})
		return okResp(out)
	case res.Denied:
		out, _ := json.Marshal(ApprovalPopupResp{Decision: "denied"})
		return okResp(out)
	case res.Approved:
		ok, verr := approval.Verify(paths, res.Passphrase)
		// Zero the passphrase as soon as Verify returns.
		res.Passphrase = ""
		if verr != nil {
			return Response{Error: "approval_popup: verify: " + verr.Error()}
		}
		if !ok {
			out, _ := json.Marshal(ApprovalPopupResp{Decision: "denied", Reason: "wrong_passphrase"})
			return okResp(out)
		}
		s.bumpActivity()
		out, _ := json.Marshal(ApprovalPopupResp{Decision: "approved"})
		return okResp(out)
	default:
		out, _ := json.Marshal(ApprovalPopupResp{Decision: "denied", Reason: "no_button"})
		return okResp(out)
	}
}

// opShellTrust — v1.14.0-rc6. Check or mark a (PID, subject) in the
// in-memory trust cache. Used by printguard to skip the approval
// popup on same-shell/same-subject repeat invocations after the
// first eval already got a passphrase.
func (s *Session) opShellTrust(payload []byte) Response {
	var req ShellTrustReq
	if err := json.Unmarshal(payload, &req); err != nil {
		return Response{Error: "shell_trust: bad payload"}
	}
	if req.PID <= 0 || req.Subject == "" {
		return Response{Error: "shell_trust: pid+subject required"}
	}
	key := fmt.Sprintf("%d:%s", req.PID, req.Subject)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.trustedShells == nil {
		s.trustedShells = map[string]bool{}
	}
	switch req.Mode {
	case "check":
		out, _ := json.Marshal(ShellTrustResp{Trusted: s.trustedShells[key]})
		return okResp(out)
	case "mark":
		s.trustedShells[key] = true
		out, _ := json.Marshal(ShellTrustResp{Trusted: true})
		return okResp(out)
	default:
		return Response{Error: "shell_trust: unknown mode " + req.Mode}
	}
}

// trustGrant — v1.14.0-rc6i. One row in the TrustContext grant map.
// Stored metadata lets `dop trust list` show operators which contexts
// are active + when they'll idle-expire. Protected by Session.mu.
type trustGrant struct {
	ContextKind  string
	ContextValue string
	Subject      string
	CreatedAt    time.Time
	LastUsedAt   time.Time
	// Source — the surface that originally granted the trust. Purely
	// for observability; never read as a security signal. e.g.
	// "print_use/local" or "print_env/phone".
	Source string
}

// trustGrantIdleTTL — how long a grant stays usable without a hit.
// Counselor-recommended 30-60min default; we go with 30m as the
// conservative floor. The absolute-max is bounded by daemon lifetime
// (logout + absolute session TTL both clear the grant map).
const trustGrantIdleTTL = 30 * time.Minute

// opTrustContext — v1.14.0-rc6i. Replaces opShellTrust with a richer
// context model + metadata + idle expiry. See protocol.go
// TrustContextReq for the mode semantics.
func (s *Session) opTrustContext(payload []byte) Response {
	var req TrustContextReq
	if err := json.Unmarshal(payload, &req); err != nil {
		return Response{Error: "trust_context: bad payload"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.trustGrants == nil {
		s.trustGrants = map[string]trustGrant{}
	}
	now := s.now()
	// Idle-expire pass: drop any grant whose LastUsedAt is older than
	// the idle TTL. Done on every op so the map stays bounded without a
	// background sweeper.
	for k, g := range s.trustGrants {
		if now.Sub(g.LastUsedAt) > trustGrantIdleTTL {
			delete(s.trustGrants, k)
		}
	}
	switch req.Mode {
	case "check":
		if req.ContextKind == "" || req.ContextValue == "" || req.Subject == "" {
			return Response{Error: "trust_context check: kind+value+subject required"}
		}
		key := req.ContextKind + ":" + req.ContextValue + ":" + req.Subject
		if g, ok := s.trustGrants[key]; ok {
			g.LastUsedAt = now
			s.trustGrants[key] = g
			out, _ := json.Marshal(TrustContextResp{Trusted: true})
			return okResp(out)
		}
		out, _ := json.Marshal(TrustContextResp{Trusted: false})
		return okResp(out)
	case "mark":
		if req.ContextKind == "" || req.ContextValue == "" || req.Subject == "" {
			return Response{Error: "trust_context mark: kind+value+subject required"}
		}
		key := req.ContextKind + ":" + req.ContextValue + ":" + req.Subject
		g, exists := s.trustGrants[key]
		if !exists {
			g = trustGrant{
				ContextKind:  req.ContextKind,
				ContextValue: req.ContextValue,
				Subject:      req.Subject,
				CreatedAt:    now,
			}
		}
		g.LastUsedAt = now
		s.trustGrants[key] = g
		out, _ := json.Marshal(TrustContextResp{Trusted: true})
		return okResp(out)
	case "list":
		out := make([]TrustGrantInfo, 0, len(s.trustGrants))
		for _, g := range s.trustGrants {
			out = append(out, TrustGrantInfo{
				ContextKind:  g.ContextKind,
				ContextValue: g.ContextValue,
				Subject:      g.Subject,
				CreatedUnix:  g.CreatedAt.Unix(),
				LastUsedUnix: g.LastUsedAt.Unix(),
				Source:       g.Source,
			})
		}
		b, _ := json.Marshal(TrustContextResp{Grants: out})
		return okResp(b)
	case "revoke":
		if req.RevokeAll {
			n := len(s.trustGrants)
			s.trustGrants = map[string]trustGrant{}
			b, _ := json.Marshal(TrustContextResp{Revoked: n})
			return okResp(b)
		}
		if req.ContextKind == "" || req.ContextValue == "" || req.Subject == "" {
			return Response{Error: "trust_context revoke: kind+value+subject required (or set revoke_all)"}
		}
		key := req.ContextKind + ":" + req.ContextValue + ":" + req.Subject
		if _, ok := s.trustGrants[key]; ok {
			delete(s.trustGrants, key)
			b, _ := json.Marshal(TrustContextResp{Revoked: 1})
			return okResp(b)
		}
		b, _ := json.Marshal(TrustContextResp{Revoked: 0})
		return okResp(b)
	default:
		return Response{Error: "trust_context: unknown mode " + req.Mode}
	}
}

// --- context-cancellation helper for shutdown-on-context ---

// RunWithContext blocks until the session ends or ctx is cancelled.
func (s *Session) RunWithContext(ctx context.Context) {
	select {
	case <-s.done:
	case <-ctx.Done():
		s.Shutdown()
	}
}

// discard is a scratch io.Writer used by daemonize (below) to eat any
// stragglers on stdout/stderr after we've reported readiness.
type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

var _ io.Writer = discard{}
