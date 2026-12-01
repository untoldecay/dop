// `dop approver-host` (dop-jhc, dop-ios dpi-dds phase 1) — an always-on
// server (Linux box, container) that acts as one more admin machine of
// the operator, with its own admin identity, and does exactly one
// thing: approve lease requests (`dop use --remote`) and remote claims
// (`dop claim --remote`) that a paired phone signed. The operator's Mac
// can be off.
//
//	run     unlock the admin key from a passphrase file (0600), start an
//	        approver host session (no idle timeout; key ops need a ticket,
//	        see internal/admin/hostmode.go), pull the vault every few
//	        seconds, forward open questions to the phones THIS admin
//	        paired, act on their verified answers through
//	        `dop approve-remote … --device-decision`, push. No dialog, no
//	        passphrase approval. Optional HTTP health endpoint.
//	status  what the running host session says
//	check   the setup, without starting anything
//
// Setup and the security model: docs/09-approver-host.md.

package dopcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fray/dop/internal/admin"
	"github.com/fray/dop/internal/audit"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/sopsfile"
	"github.com/fray/dop/internal/vault"
	"github.com/fray/dop/internal/vaultgit"
	"github.com/fray/dop/internal/version"
)

const approverHostUsage = `usage:
  dop approver-host run [--passphrase-file F] [--health-addr ADDR] [--interval 5s] [--wait]
                         approve phone-signed lease requests and remote claims (foreground)
  dop approver-host set-passphrase [--passphrase-file F] [--passphrase-stdin]
                         check the admin passphrase unlocks the key, write it to the 0600 file
  dop approver-host status [--json]   the running host session
  dop approver-host check [--passphrase-file F]
                         check the setup (passphrase file, key, vault, phones) without starting

env: DOP_APPROVER_PASSPHRASE_FILE, DOP_APPROVER_HEALTH_ADDR, DOP_APPROVER_INTERVAL, DOP_APPROVER_WAIT=1
setup: docs/09-approver-host.md`

// approverHostVia is the via= of every approval an approver host makes.
const approverHostVia = "approver-host"

func runApproverHost(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, approverHostUsage)
		return 2
	}
	switch args[0] {
	case "run":
		return runApproverHostRun(args[1:])
	case "status":
		return runApproverHostStatus(args[1:])
	case "set-passphrase":
		return runApproverHostSetPassphrase(args[1:])
	case "check":
		return runApproverHostCheck(args[1:])
	case "help", "-h", "--help":
		fmt.Println(approverHostUsage)
		return 0
	}
	fmt.Fprintf(os.Stderr, "dop approver-host: unknown subcommand %q\n%s\n", args[0], approverHostUsage)
	return 2
}

// defaultPassphraseFile: DOP_APPROVER_PASSPHRASE_FILE, else
// <dop root>/approver-host.passphrase.
func defaultPassphraseFile(paths *config.Paths) string {
	if f := os.Getenv("DOP_APPROVER_PASSPHRASE_FILE"); f != "" {
		return f
	}
	return filepath.Join(paths.Root, "approver-host.passphrase")
}

// readPassphraseFile reads the admin login passphrase. The file must be
// a regular file owned by this user with no group / other access.
func readPassphraseFile(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("passphrase file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("passphrase file %s: not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return "", fmt.Errorf("passphrase file %s: mode %04o — it must be readable by this user only (chmod 600)", path, perm)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return "", fmt.Errorf("passphrase file %s: owned by uid %d, not this user (%d)", path, st.Uid, os.Geteuid())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("passphrase file: %w", err)
	}
	line, _, _ := strings.Cut(string(b), "\n")
	line = strings.TrimRight(line, "\r")
	for i := range b {
		b[i] = 0
	}
	if line == "" {
		return "", fmt.Errorf("passphrase file %s is empty", path)
	}
	return line, nil
}

// hostNotReady says what setup step is missing ("" = ready to start).
// Never a secret: it is what the health endpoint shows while waiting.
func hostNotReady(paths *config.Paths, passFile string) string {
	if !admin.KeyFileExists(paths) {
		return "no admin key yet — join the vault: dop admin join <vault-url> <PIN>"
	}
	if _, err := os.Stat(filepath.Join(paths.Vault, ".git")); err != nil {
		return "no vault clone yet — dop admin join attaches it"
	}
	if c := admin.NewClient(admin.SockPath(paths)); c.SessionActive() {
		return "an admin session is running on this machine (setup?) — dop admin logout when done"
	}
	if _, err := os.Stat(passFile); err != nil {
		return "no passphrase file yet — write the admin passphrase to " + passFile + " (chmod 600)"
	}
	return ""
}

// hostHealth is what the health endpoint serves. Nothing secret: no
// subject, host, key, token or relay URL.
type hostHealth struct {
	mu        sync.Mutex
	state     string // "setup" | "running" | "stopped"
	reason    string
	sock      string
	phones    func() int
	pending   int
	lastCheck time.Time
	lastPull  time.Time
	pullErr   bool
	interval  time.Duration
}

type hostHealthJSON struct {
	State           string `json:"state"`
	Reason          string `json:"reason,omitempty"`
	SessionUnlocked bool   `json:"session_unlocked"`
	HostMode        bool   `json:"host_mode"`
	Watcher         string `json:"watcher"`
	Phones          int    `json:"phones"`
	Pending         int    `json:"pending"`
	LastCheck       string `json:"last_check,omitempty"`
	LastPullOK      string `json:"last_pull_ok,omitempty"`
	PullFailing     bool   `json:"pull_failing"`
	Version         string `json:"version"`
}

func (h *hostHealth) set(state, reason string) {
	h.mu.Lock()
	h.state, h.reason = state, reason
	h.mu.Unlock()
}

func (h *hostHealth) snapshot() (hostHealthJSON, int) {
	h.mu.Lock()
	out := hostHealthJSON{State: h.state, Reason: h.reason, Pending: h.pending, PullFailing: h.pullErr, Version: version.Short(), Watcher: "off"}
	if !h.lastCheck.IsZero() {
		out.LastCheck = h.lastCheck.UTC().Format(time.RFC3339)
	}
	if !h.lastPull.IsZero() {
		out.LastPullOK = h.lastPull.UTC().Format(time.RFC3339)
	}
	state, last, every, sock, phones := h.state, h.lastCheck, h.interval, h.sock, h.phones
	h.mu.Unlock()
	if phones != nil {
		out.Phones = phones()
	}
	code := http.StatusOK
	if state == "running" {
		if st, err := admin.NewClient(sock).Status(); err == nil {
			out.SessionUnlocked, out.HostMode = st.Unlocked, st.HostMode
		}
		stale := every*3 + time.Minute
		if !last.IsZero() && time.Since(last) < stale {
			out.Watcher = "on"
		}
		if !out.SessionUnlocked || !out.HostMode || (out.Watcher != "on" && time.Since(last) > stale && !last.IsZero()) {
			code = http.StatusServiceUnavailable
		}
	}
	if state == "stopped" {
		code = http.StatusServiceUnavailable
	}
	return out, code
}

func (h *hostHealth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/healthz" {
		http.NotFound(w, r)
		return
	}
	out, code := h.snapshot()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(out)
}

func serveHostHealth(addr string, h *hostHealth) (*http.Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("health endpoint: %w", err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	fmt.Fprintf(os.Stderr, "dop approver-host: health on http://%s/healthz\n", ln.Addr())
	return srv, nil
}

func runApproverHostRun(args []string) int {
	fs := flag.NewFlagSet("approver-host run", flag.ExitOnError)
	passFlag := fs.String("passphrase-file", "", "file holding the admin login passphrase, mode 0600 (default: DOP_APPROVER_PASSPHRASE_FILE, else <dop home>/approver-host.passphrase)")
	healthAddr := fs.String("health-addr", os.Getenv("DOP_APPROVER_HEALTH_ADDR"), "serve GET /healthz on this address (e.g. :8000); empty = off")
	interval := fs.Duration("interval", envDuration("DOP_APPROVER_INTERVAL", 5*time.Second), "how often to pull the vault and poll the phones")
	wait := fs.Bool("wait", os.Getenv("DOP_APPROVER_WAIT") == "1", "until setup is complete, wait (and serve the health endpoint) instead of exiting")
	_ = fs.Parse(args)
	fail := func(err error) int { fmt.Fprintf(os.Stderr, "dop approver-host: %v\n", err); return 1 }
	paths, err := config.Resolve()
	if err != nil {
		return fail(err)
	}
	passFile := *passFlag
	if passFile == "" {
		passFile = defaultPassphraseFile(paths)
	}
	// Nothing here may pop a dialog or a TUI; the children inherit these.
	for _, k := range []string{"DOP_NO_TUI", "DOP_NO_POPUP", "DOP_NO_AUTO_UNLOCK", "DOP_NO_NOTIFY"} {
		os.Setenv(k, "1")
	}
	if *interval < time.Second {
		*interval = time.Second
	}
	sock := admin.SockPath(paths)
	health := &hostHealth{state: "setup", sock: sock, interval: *interval}
	var srv *http.Server
	if *healthAddr != "" {
		if srv, err = serveHostHealth(*healthAddr, health); err != nil {
			return fail(err)
		}
		defer srv.Close()
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	// Setup not finished: say what is missing; with --wait, keep
	// checking (a container stays up while the operator sets it up
	// through `docker exec` / `cloudron exec`).
	for {
		why := hostNotReady(paths, passFile)
		if why == "" {
			break
		}
		health.set("setup", why)
		if !*wait {
			return fail(errors.New(why))
		}
		select {
		case <-sigs:
			return 0
		case <-time.After(5 * time.Second):
		}
	}
	pass, err := readPassphraseFile(passFile)
	if err != nil {
		health.set("setup", "passphrase file refused (see the log)")
		return fail(err)
	}
	keys, err := admin.LoadAndUnwrap(paths, pass)
	pass = ""
	if err != nil {
		health.set("setup", "the passphrase file does not unlock the admin key")
		return fail(fmt.Errorf("unlock: %w", err))
	}
	if admin.NewClient(sock).SessionActive() {
		return fail(errors.New("an admin session is already running here — dop admin logout first"))
	}
	s, err := admin.StartSession(admin.SessionOpts{Keys: keys, Paths: paths, SockPath: sock,
		IdleTTL: admin.NoExpiry, AbsTTL: admin.NoExpiry, HostMode: true})
	if err != nil {
		return fail(err)
	}
	defer s.Shutdown()
	// This process's own calls (pull + merge, phone list, card
	// signatures) carry the process ticket, in memory only.
	admin.SetProcessTicket(s.HostTicket())
	st, _ := admin.NewClient(sock).Status()
	pub := ""
	if st != nil {
		pub = st.AdminPubkey
	}
	audit.Append(paths, audit.Event{Kind: audit.EventAdminLogin, Actor: pub, Extra: map[string]string{"via": approverHostVia}})

	w := newHostWatcher(paths, s)
	w.report = s.SetWatcherState
	w.pull = func() {
		err := hostSync(paths)
		health.mu.Lock()
		if err == nil {
			health.lastPull, health.pullErr = time.Now(), false
		} else {
			health.pullErr = true
		}
		health.mu.Unlock()
		if err == nil {
			touchPullMarker(paths)
		}
	}
	w.ticked = func(pending int) {
		health.mu.Lock()
		health.pending, health.lastCheck = pending, time.Now()
		health.mu.Unlock()
	}
	health.mu.Lock()
	health.phones = w.phone.reachable
	health.mu.Unlock()
	health.set("running", "")
	s.SetWatcherState("on (approver host: phones only) · starting")
	short := pub
	if len(short) > 16 {
		short = short[:16] + "…"
	}
	fmt.Fprintf(os.Stderr, "dop approver-host: running as admin %s — approves only phone-signed lease requests and remote claims (every %s)\n", short, *interval)

	stop := make(chan struct{})
	var once sync.Once
	end := func() { once.Do(func() { close(stop) }) }
	go func() { <-sigs; end() }()
	go func() { s.Wait(); end() }() // the session ended under us
	for {
		w.tick()
		select {
		case <-stop:
		case <-time.After(*interval):
			continue
		}
		break
	}
	health.set("stopped", "")
	audit.Append(paths, audit.Event{Kind: audit.EventAdminLogout, Actor: pub, Extra: map[string]string{"via": approverHostVia}})
	fmt.Fprintln(os.Stderr, "dop approver-host: stopped")
	return 0
}

// hostSync pulls (and merges) the vault, then pushes what this host
// committed but could not push — an approval whose push lost a race with
// a server staging a request lands on the next tick instead of waiting
// for someone to run `dop push`.
func hostSync(paths *config.Paths) error {
	if err := autoPullAndMerge(paths); err != nil {
		return err
	}
	team := gitTeamRef(paths.Vault)
	if ahead, err := gitRevListCount(paths.Vault, team+"..HEAD"); err == nil && ahead > 0 {
		if err := runGit(io.Discard, paths.Vault, "push"); err != nil {
			return fmt.Errorf("push: %w", err)
		}
	}
	return nil
}

// newHostWatcher is the approval watcher in phone-only mode: no dialog,
// forwards to the phones this admin paired (paired_by = its key), acts
// only on their verified answers, with a one-shot ticket per command.
func newHostWatcher(paths *config.Paths, s *admin.Session) *approvalWatcher {
	w := newApprovalWatcher(paths)
	w.phoneOnly = true
	w.prompt = nil
	w.notify = nil
	w.run = ticketedRun(s.IssueTicket, s.RevokeTicket)
	w.phone.strict = true
	w.phone.via = approverHostVia
	return w
}

// ticketedRun runs `dop approve-remote` for one phone answer. The child
// gets a one-shot ticket on an inherited pipe (fd 3) — not argv, not
// the environment — and the ticket dies when the child exits. Only the
// two commands the phone bridge sends are allowed.
func ticketedRun(issue func(time.Duration) string, revoke func(string)) func(args []string, stdin string) error {
	return func(args []string, stdin string) error {
		if !phoneCommand(args) {
			return fmt.Errorf("approver host: refusing to run %q", strings.Join(args, " "))
		}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		r, wp, err := os.Pipe()
		if err != nil {
			return err
		}
		tk := issue(3 * time.Minute)
		defer revoke(tk)
		_, werr := wp.WriteString(tk)
		wp.Close()
		if werr != nil {
			r.Close()
			return werr
		}
		cmd := exec.Command(self, args...)
		cmd.Env = append(os.Environ(), "DOP_NO_TUI=1", "DOP_NO_POPUP=1", admin.TicketFDEnv+"=3")
		cmd.ExtraFiles = []*os.File{r}
		cmd.Stdin = strings.NewReader(stdin + "\n")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err = cmd.Run()
		r.Close()
		if err != nil {
			return fmt.Errorf("%s", strings.TrimSpace(stderr.String()))
		}
		return nil
	}
}

// phoneCommand: `approve-remote … --device-decision FILE` or
// `approve-remote … --reject`, and never a passphrase.
func phoneCommand(args []string) bool {
	if len(args) == 0 || args[0] != "approve-remote" {
		return false
	}
	device, reject := false, false
	for _, a := range args {
		switch a {
		case "--device-decision":
			device = true
		case "--reject":
			reject = true
		case "--passphrase-stdin":
			return false
		}
	}
	return device != reject
}

// approverHostGuard refuses a command on an approver host session,
// unless this process is the host itself or a child it started for one
// phone-signed approval (it holds a ticket).
func approverHostGuard(client *admin.Client) error {
	st, err := client.Status()
	if err != nil || !st.HostMode || admin.HasProcessTicket() {
		return nil
	}
	return errors.New("this machine's admin session is an approver host (`dop approver-host run`): it only approves phone-signed lease requests and remote claims — nothing else can use it")
}

// approverHostSession reports whether client's session is an approver
// host one, and its admin key.
func approverHostSession(client *admin.Client) (bool, string) {
	st, err := client.Status()
	if err != nil || !st.HostMode {
		return false, ""
	}
	return true, st.AdminPubkey
}

// onApproverHost: the session on this machine is an approver host one.
func onApproverHost(paths *config.Paths) bool {
	on, _ := approverHostSession(admin.NewClient(admin.SockPath(paths)))
	return on
}

// hostVia is via=approver-host on an approver host, else via.
func hostVia(on bool, via map[string]string) map[string]string {
	if !on {
		return via
	}
	if via == nil {
		via = map[string]string{}
	}
	if via["via"] == "phone" {
		via["decided_by"] = "phone"
	}
	via["via"] = approverHostVia
	return via
}

// checkHostPhone: on an approver host, only a phone this admin paired
// approves.
func checkHostPhone(v *vault.Vault, deviceID, adminPub string) error {
	p, ok := v.Phones[deviceID]
	if !ok {
		return fmt.Errorf("device decision: %s is not a paired phone", deviceID)
	}
	if p.PairedBy == "" || !strings.EqualFold(p.PairedBy, adminPub) {
		return fmt.Errorf("device decision: phone %s was not paired by this approver host — pair it here with `dop phone pair`", deviceID)
	}
	return nil
}

// runApproverHostSetPassphrase writes the passphrase file: asked (or on
// stdin), checked against the admin key, written 0600 by this user. The
// last setup step — a waiting `run --wait` starts on it.
func runApproverHostSetPassphrase(args []string) int {
	fs := flag.NewFlagSet("approver-host set-passphrase", flag.ExitOnError)
	passFlag := fs.String("passphrase-file", "", "as for run")
	fromStdin := fs.Bool("passphrase-stdin", false, "read the admin passphrase from stdin")
	_ = fs.Parse(args)
	fail := func(err error) int { fmt.Fprintf(os.Stderr, "dop approver-host set-passphrase: %v\n", err); return 1 }
	paths, _ := config.Resolve()
	passFile := *passFlag
	if passFile == "" {
		passFile = defaultPassphraseFile(paths)
	}
	if !admin.KeyFileExists(paths) {
		return fail(errors.New(errNoAdminKey))
	}
	pass, err := readPassphrase("Admin passphrase (the one `dop admin login` takes): ", *fromStdin)
	if err != nil {
		return fail(err)
	}
	if _, err := admin.LoadAndUnwrap(paths, pass); err != nil {
		return fail(fmt.Errorf("that passphrase does not unlock this machine's admin key: %w", err))
	}
	if err := os.MkdirAll(filepath.Dir(passFile), 0o700); err != nil {
		return fail(err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(passFile), ".approver-host-pass-*")
	if err != nil {
		return fail(err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fail(err)
	}
	if _, err := tmp.WriteString(pass + "\n"); err != nil {
		tmp.Close()
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		return fail(err)
	}
	if err := os.Rename(tmp.Name(), passFile); err != nil {
		return fail(err)
	}
	fmt.Fprintf(os.Stderr, "dop approver-host: passphrase file written (%s, mode 0600)\n", passFile)
	return 0
}

func runApproverHostStatus(args []string) int {
	fs := flag.NewFlagSet("approver-host status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)
	paths, _ := config.Resolve()
	st, err := admin.NewClient(admin.SockPath(paths)).Status()
	if *asJSON {
		out := map[string]any{"running": false}
		if err == nil {
			out = map[string]any{"running": st.HostMode, "unlocked": st.Unlocked, "host_mode": st.HostMode,
				"watcher": st.Watcher, "admin_pubkey": st.AdminPubkey, "version": st.Version}
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
		return 0
	}
	if err != nil {
		fmt.Println("not running (no admin session on this machine)")
		return 1
	}
	if !st.HostMode {
		fmt.Println("not running — the admin session here is a normal one (dop admin status)")
		return 1
	}
	fmt.Println("running")
	fmt.Printf("  admin pubkey:  %s\n", st.AdminPubkey)
	fmt.Printf("  watcher:       %s\n", st.Watcher)
	fmt.Printf("  since:         %s\n", time.Unix(st.StartedAtUnix, 0).Format(time.RFC3339))
	fmt.Printf("  version:       %s\n", st.Version)
	return 0
}

// runApproverHostCheck checks the setup without starting a session: the
// passphrase file, the key it unlocks, the vault it decrypts, the phones
// this admin paired, the vault remote. Prints no secret.
func runApproverHostCheck(args []string) int {
	fs := flag.NewFlagSet("approver-host check", flag.ExitOnError)
	passFlag := fs.String("passphrase-file", "", "as for run")
	_ = fs.Parse(args)
	paths, _ := config.Resolve()
	passFile := *passFlag
	if passFile == "" {
		passFile = defaultPassphraseFile(paths)
	}
	bad := 0
	ok := func(format string, a ...any) { fmt.Printf("  ✓ "+format+"\n", a...) }
	no := func(format string, a ...any) { bad++; fmt.Printf("  ✗ "+format+"\n", a...) }
	fmt.Printf("dop home: %s\n", paths.Root)
	if !admin.KeyFileExists(paths) {
		no("no admin key — dop admin join <vault-url> <PIN> (on the Mac: Devices › Add machine)")
		return 1
	}
	ok("admin key %s", admin.KeyFile(paths))
	g, err := vaultgit.Open(paths.Vault)
	if err != nil {
		no("no vault clone at %s", paths.Vault)
		return 1
	}
	ok("vault clone, remote host %s", vaultgit.Host(g.RemoteURL()))
	pass, err := readPassphraseFile(passFile)
	if err != nil {
		no("%v", err)
		return 1
	}
	keys, err := admin.LoadAndUnwrap(paths, pass)
	if err != nil {
		no("passphrase file %s does not unlock the key: %v", passFile, err)
		return 1
	}
	pub := keys.AdminPubkey()
	ok("passphrase file %s unlocks admin %s…", passFile, pub[:16])
	raw, err := os.ReadFile(vaultFilePath(paths))
	if err != nil {
		no("vault.yaml: %v", err)
		return 1
	}
	plain, err := sopsfile.Decrypt(raw, keys.Age)
	if err != nil {
		no("this admin cannot decrypt the vault (was the join approved on the Mac?): %v", err)
		return 1
	}
	v, err := vault.ParsePlain(plain)
	if err != nil {
		no("vault: %v", err)
		return 1
	}
	ok("vault decrypts")
	var mine []string
	for id, p := range v.Phones {
		if p.PairedBy != "" && strings.EqualFold(p.PairedBy, pub) {
			mine = append(mine, fmt.Sprintf("%s (%s)", p.Name, id))
		}
	}
	sort.Strings(mine)
	if len(mine) == 0 {
		no("no phone paired by this admin — dop admin login, dop phone pair --relay <URL>, dop admin logout")
	} else {
		ok("phones paired by this admin: %s", strings.Join(mine, ", "))
	}
	if c := admin.NewClient(admin.SockPath(paths)); c.SessionActive() {
		if on, _ := approverHostSession(c); on {
			ok("approver host session running")
		} else {
			no("a normal admin session is running — dop admin logout before dop approver-host run")
		}
	}
	if bad > 0 {
		return 1
	}
	return 0
}
