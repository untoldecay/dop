// `dop phone make-admin <phone>` (dop-4rd): the last step of pairing a
// phone. The phone joins the vault as an admin of its own (dpi-dds) so
// it can approve while every Mac is off, and the operator types nothing
// on the phone:
//
//  1. open a device invite named after the phone;
//  2. send it a signed, sealed admin-setup card (vault URL, PIN; PROTOCOL
//     §10) through its inbox;
//  3. the phone answers with one Face ID: approve + its new SSH key;
//  4. on GitHub, add that key as a deploy key of the vault repo (this
//     repo only, this phone only, removed with the phone);
//  5. wait for the phone's join and approve it: it co-owns what this
//     admin owns (dop-6ll), and its machine record links the pairing so
//     it shows under Devices, not Team.
//
// The TUI's Pair phone flow runs it right after the pairing is stored.

package dopcli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/fray/dop/internal/admin"
	"github.com/fray/dop/internal/admininvite"
	"github.com/fray/dop/internal/approval"
	"github.com/fray/dop/internal/audit"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/phone"
	"github.com/fray/dop/internal/vault"
)

func runPhoneMakeAdmin(args []string) int {
	fs := flag.NewFlagSet("phone make-admin", flag.ExitOnError)
	fromStdin := fs.Bool("passphrase-stdin", false, "read the approval passphrase from stdin")
	wait := fs.Duration("wait", 15*time.Minute, "how long to wait for the phone")
	existing := fs.String("existing", "", "the phone already joined as this team entry: only link it to the pairing")
	noDeployKey := fs.Bool("no-deploy-key", false, "don't add a GitHub deploy key (the phone then asks for a repo token)")
	pos := parseInterspersed(fs, args)
	fail := func(err error) int { fmt.Fprintf(os.Stderr, "dop phone make-admin: %v\n", err); return 1 }
	step := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "  • "+f+"\n", a...) }
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "usage: dop phone make-admin <id|name> [--passphrase-stdin] [--existing TEAM-ENTRY] [--no-deploy-key]")
		return 2
	}
	paths, _ := config.Resolve()
	client, err := requireAdminSession(paths)
	if err != nil {
		return fail(err)
	}
	_ = gitQuiet(paths.Vault, "pull", "--ff-only")
	v, vp, err := loadVaultViaDaemon(client, paths)
	if err != nil {
		return fail(err)
	}
	id, p, err := findPhone(v, pos[0])
	if err != nil {
		return fail(err)
	}
	if k, m := v.PhoneMachine(id); k != "" {
		fmt.Fprintf(os.Stderr, "dop phone make-admin: %s is already an admin (%s)\n", p.Name, m.Admin)
		return 0
	}
	if *existing != "" {
		return linkPhoneAdmin(client, paths, vp, v, id, p, *existing)
	}

	pass, err := readPassphrase("Approval passphrase: ", *fromStdin)
	if err != nil {
		return fail(err)
	}
	if ok, err := approval.Verify(paths, pass); err != nil || !ok {
		if err == nil {
			err = errors.New("approval passphrase incorrect")
		}
		return fail(err)
	}

	origin := vaultOriginURL(paths.Vault)
	if origin == "" {
		return fail(errors.New("the vault has no git origin: the phone has nothing to clone"))
	}
	setup := phone.AdminSetup{VaultURL: origin}
	owner, repo, onGitHub := githubRepo(origin)
	if onGitHub && !*noDeployKey && ghCanAdmin(owner, repo) {
		setup.DeployKey, setup.SSHURL = true, "git@github.com:"+owner+"/"+repo+".git"
	}

	inviteID, pin, rc := openAdminInvite(paths, client, p.Name, "device", time.Hour, false, false)
	if rc != 0 {
		return rc
	}
	setup.PIN, setup.InviteID = pin, inviteID
	cancel := func() { _ = runTeamCancelInvite([]string{inviteID}) }
	step("invite opened for %s", p.Name)

	signer, err := adminCardSigner(client)
	if err != nil {
		cancel()
		return fail(err)
	}
	now := time.Now()
	host := phoneVaultLabel()
	card := phone.Card{V: 1, RequestID: "setup:" + inviteID, Kind: phone.KindAdminSetup,
		Title: "Finish setting up this phone", Subject: p.Name, Who: host, Where: host,
		Effect:  "This phone gets its own admin key, locked by Face ID, so it can approve while your Mac is off.",
		Options: []string{}, Risk: phone.RiskRoutine, Nonce: phone.NewNonce(),
		IssuedAt: phone.FormatTime(now), ExpiresAt: phone.FormatTime(now.Add(*wait)), Vault: host, Setup: &setup}
	ctx := context.Background()
	itemID, err := forwardCard(ctx, id, p, card, signer)
	if err != nil {
		cancel()
		return fail(fmt.Errorf("send to the phone: %w", err))
	}
	step("sent to the phone: confirm with Face ID there")

	deadline := now.Add(*wait)
	d, err := waitPhoneDecision(ctx, p, itemID, deadline)
	if err != nil {
		cancel()
		return fail(err)
	}
	var opts []string
	if d.Decision == phone.Approve && d.Choice != "" {
		if !phone.SSHKeyLine(d.Choice) {
			cancel()
			return fail(errors.New("the phone's answer is not an ssh-ed25519 key"))
		}
		opts = []string{d.Choice}
	}
	if _, err := checkForwarded(*d, id, p, phone.Card{RequestID: card.RequestID, Nonce: card.Nonce,
		Options: opts, IssuedAt: card.IssuedAt, ExpiresAt: card.ExpiresAt}); err != nil {
		cancel()
		return fail(fmt.Errorf("answer refused: %w", err))
	}
	if d.Decision != phone.Approve {
		cancel()
		fmt.Fprintf(os.Stderr, "dop phone make-admin: declined on the phone; %s stays paired, not an admin\n", p.Name)
		return 1
	}

	deployRef := ""
	switch {
	case setup.DeployKey && d.Choice != "":
		title := fmt.Sprintf("dop phone %s (%s)", p.Name, id[:8])
		keyID, err := ghAddDeployKey(owner, repo, title, d.Choice)
		if err != nil {
			cancel()
			return fail(fmt.Errorf("add the phone's deploy key: %w", err))
		}
		deployRef = fmt.Sprintf("github.com/%s/%s#%s", owner, repo, keyID)
		step("the phone's key can read and write %s/%s (deploy key: this repo, this phone)", owner, repo)
	case setup.DeployKey:
		step("the phone sent no key: it asks for a repo token")
	default:
		step("no deploy key (not GitHub, or gh can't administer the repo): the phone asks for a repo token")
	}

	step("waiting for the phone to join")
	resp, err := waitInviteResponse(paths, inviteID, deadline)
	if err != nil {
		if deployRef != "" {
			_ = ghDeleteDeployKey(deployRef)
		}
		cancel()
		return fail(err)
	}
	if err := resp.Verify(); err != nil {
		cancel()
		return fail(fmt.Errorf("join response: %w", err))
	}
	inv, err := admininvite.ReadInvite(paths, inviteID)
	if err != nil {
		return fail(err)
	}
	if rc := completeInviteFor(client, paths, *inv, resp, id, deployRef); rc != 0 {
		return rc
	}
	audit.Append(paths, audit.Event{Kind: audit.EventPhonePaired, Subject: p.Name,
		Extra: map[string]string{"device_id": id, "admin": "joined", "deploy_key": deployRef}})
	fmt.Fprintf(os.Stderr, "dop phone make-admin: %s is an admin: it approves while your Mac is off\n", p.Name)
	return 0
}

// linkPhoneAdmin records that team entry name is the phone's own admin
// (it joined before pairing did this): Devices then shows it.
func linkPhoneAdmin(client *admin.Client, paths *config.Paths, vp string, v *vault.Vault, id string, p vault.Phone, name string) int {
	a, ok := v.Admins[name]
	if !ok {
		fmt.Fprintf(os.Stderr, "dop phone make-admin: no team entry %q\n", name)
		return 1
	}
	st, err := client.Status()
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop phone make-admin: %v\n", err)
		return 1
	}
	key, m := name, vault.Machine{}
	for k, mm := range v.Machines {
		if mm.Admin == name {
			key, m = k, mm
		}
	}
	if m.Owner == "" {
		m = vault.Machine{Owner: v.MachineOwner(st.AdminPubkey), Hostname: p.Name, Admin: name,
			Ed25519Pubkey: a.Ed25519Pubkey, JoinedAt: a.AddedAt}
	}
	m.Phone = id
	if v.Machines == nil {
		v.Machines = map[string]vault.Machine{}
	}
	v.Machines[key] = m
	if err := saveVaultViaDaemon(client, paths, vp, v); err != nil {
		fmt.Fprintf(os.Stderr, "dop phone make-admin: %v\n", err)
		return 1
	}
	_ = gitAddCommitPush(paths.Vault, ".", "dop: "+name+" is the admin of phone "+p.Name)
	fmt.Fprintf(os.Stderr, "dop phone make-admin: %s is linked to %s: it shows under Devices\n", name, p.Name)
	return 0
}

func waitPhoneDecision(ctx context.Context, p vault.Phone, itemID string, deadline time.Time) (*phone.Decision, error) {
	r := phone.NewRelay(p.RelayURL)
	for time.Now().Before(deadline) {
		d, err := r.GetDecision(ctx, itemID, p.InboxToken)
		if errors.Is(err, phone.ErrGone) {
			return nil, errors.New("the relay dropped the setup card (expired)")
		}
		if err == nil && d != nil {
			return d, nil
		}
		time.Sleep(phonePollEvery())
	}
	_ = r.DeleteItem(ctx, itemID, p.InboxToken)
	return nil, errors.New("no answer from the phone in time")
}

func waitInviteResponse(paths *config.Paths, inviteID string, deadline time.Time) (*admininvite.Response, error) {
	for time.Now().Before(deadline) {
		_ = gitQuiet(paths.Vault, "pull", "--ff-only")
		if r, err := admininvite.ReadResponse(paths, inviteID); err == nil {
			return r, nil
		}
		time.Sleep(phonePollEvery())
	}
	return nil, errors.New("the phone did not join in time")
}

// phonePollEvery: DOP_PHONE_POLL (tests), else 2s.
func phonePollEvery() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("DOP_PHONE_POLL")); err == nil && d > 0 {
		return d
	}
	return 2 * time.Second
}

var githubURL = regexp.MustCompile(`^(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$`)

// githubRepo splits a GitHub vault URL into owner and repo.
func githubRepo(url string) (owner, repo string, ok bool) {
	m := githubURL.FindStringSubmatch(strings.TrimSpace(url))
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

func ghCanAdmin(owner, repo string) bool {
	out, err := exec.Command("gh", "api", "repos/"+owner+"/"+repo, "--jq", ".permissions.admin").Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// ghAddDeployKey adds a write deploy key and returns its id.
func ghAddDeployKey(owner, repo, title, key string) (string, error) {
	out, err := exec.Command("gh", "api", "-X", "POST", "repos/"+owner+"/"+repo+"/keys",
		"-f", "title="+title, "-f", "key="+key, "-F", "read_only=false", "--jq", ".id").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("gh: %s", strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// ghDeleteDeployKey removes "github.com/<owner>/<repo>#<id>".
func ghDeleteDeployKey(ref string) error {
	rest, ok := strings.CutPrefix(ref, "github.com/")
	path, id, ok2 := strings.Cut(rest, "#")
	if !ok || !ok2 {
		return fmt.Errorf("bad deploy key ref %q", ref)
	}
	out, err := exec.Command("gh", "api", "-X", "DELETE", "repos/"+path+"/keys/"+id).CombinedOutput()
	if err != nil {
		return fmt.Errorf("gh: %s", strings.TrimSpace(string(out)))
	}
	return nil
}
