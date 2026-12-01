// `dop approve-remote` — admin-side counterpart of `dop claim --remote`.
// Ingests a pending remote-claim staged in the vault repo, verifies
// the agent's signature, prompts for the approval passphrase, then
// swaps the new bundle in + writes an updated signed record sidecar.

package dopcli

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fray/dop/internal/approval"
	"github.com/fray/dop/internal/approvalcard"
	"github.com/fray/dop/internal/audit"
	"github.com/fray/dop/internal/capability"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/remoteclaim"
	"github.com/fray/dop/internal/remoteuse"
	"github.com/fray/dop/internal/vault"
)

func runApproveRemote(args []string) int {
	fs := flag.NewFlagSet("approve-remote", flag.ExitOnError)
	subject := fs.String("subject", "", "subject of the remote claim to approve (required unless --list)")
	list := fs.Bool("list", false, "list pending remote claims and exit")
	reject := fs.Bool("reject", false, "drop the staged claim (or lease request) instead of approving it (no passphrase)")
	pfromStdin := fs.Bool("passphrase-stdin", false, "read approval passphrase from stdin")
	use := fs.String("use", "", "v1.21 — answer a `dop use --remote` request: request id prefix or subject")
	lease := fs.Duration("lease", 10*time.Minute, "with --use: how long the lease lives (the operator picks, never the agent; capped by the bearer's --lease-cap)")
	deviceDecision := fs.String("device-decision", "", "a signed decision from a paired phone (JSON file) instead of the approval passphrase; re-verified against the vault")
	_ = fs.Parse(args)
	leaseSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "lease" {
			leaseSet = true
		}
	})
	if *deviceDecision != "" && (*pfromStdin || *reject) {
		fmt.Fprintln(os.Stderr, "dop approve-remote: --device-decision cannot be combined with --passphrase-stdin or --reject")
		return 2
	}

	paths, _ := config.Resolve()

	if *list {
		return runApproveRemoteList(paths)
	}
	if *use != "" {
		return runApproveRemoteUse(paths, *use, *lease, leaseSet, *reject, *pfromStdin, *deviceDecision)
	}
	if *subject == "" {
		fmt.Fprintln(os.Stderr, "usage: dop approve-remote --subject S  |  --use ID --lease 10m  |  --list")
		return 2
	}
	client, err := requireAdminSession(paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: %v\n", err)
		return 1
	}
	onHost, hostPub := approverHostSession(client)
	if onHost && *deviceDecision == "" && !*reject {
		fmt.Fprintln(os.Stderr, "dop approve-remote: an approver host approves only with a phone's signed decision (--device-decision), never with the passphrase")
		return 1
	}
	if *deviceDecision == "" && !approval.Configured(paths) {
		fmt.Fprintln(os.Stderr, "dop approve-remote: no approval passphrase set — run `dop admin set-approval`")
		return 1
	}

	all, err := remoteclaim.List(paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: %v\n", err)
		return 1
	}
	var match *remoteclaim.Request
	for _, r := range all {
		if r.Subject == *subject {
			if match != nil {
				fmt.Fprintf(os.Stderr, "dop approve-remote: multiple remote claims for %q — narrow with `--list`\n", *subject)
				return 1
			}
			match = r
		}
	}
	if match == nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: no pending remote claim for subject %q\n", *subject)
		return 1
	}
	if *reject {
		return runRejectRemote(paths, match, onHost)
	}
	if time.Now().After(match.ExpiresAt) {
		fmt.Fprintf(os.Stderr, "dop approve-remote: this claim expired at %s\n", match.ExpiresAt.Format(time.RFC3339))
		return 1
	}
	if err := match.Verify(); err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: %v (agent did not correctly sign the request)\n", err)
		return 1
	}

	// Present the claim so the admin can confirm identity out-of-band.
	fmt.Fprintln(os.Stderr, "Remote claim:")
	fmt.Fprintf(os.Stderr, "  subject:      %s\n", match.Subject)
	fmt.Fprintf(os.Stderr, "  host:         %s\n", match.Host)
	fmt.Fprintf(os.Stderr, "  pubkey:       %s (%s)\n", match.Pubkey, match.EffectiveKeyType())
	fmt.Fprintf(os.Stderr, "  requested at: %s\n", match.RequestedAt.Format(time.RFC3339))
	fmt.Fprintf(os.Stderr, "  new gen:      %d\n", match.NewGeneration)

	// Passphrase gate.
	card := approvalcard.Card{Kind: approvalcard.KindRemoteClaim, Subject: match.Subject,
		Who: "agent key " + match.EffectiveKeyType() + " " + short(match.Pubkey), Where: match.Host, Expires: match.ExpiresAt}
	fmt.Fprintln(os.Stderr, card.Body())
	if *deviceDecision == "" {
		if rc := remoteClaimPassphraseGate(paths, match, *pfromStdin); rc != 0 {
			return rc
		}
	}

	// Load vault, locate the capability record.
	v, vaultPath, err := loadVaultViaDaemon(client, paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: %v\n", err)
		return 1
	}
	// A phone's signed answer stands in for the passphrase (pairing it
	// took the passphrase). Re-verified here against the vault — never
	// taken on the watcher's word.
	via := map[string]string{}
	if *deviceDecision != "" {
		d, err := verifyDeviceDecision(v, *deviceDecision, "claim:"+match.LookupID, nil, match.RequestedAt, match.ExpiresAt)
		if err == nil && onHost {
			err = checkHostPhone(v, d.DeviceID, hostPub)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "dop approve-remote: %v\n", err)
			audit.Append(paths, audit.Event{Kind: audit.EventClaimDenied, Subject: match.Subject, LookupID: match.LookupID,
				Extra: map[string]string{"reason": "remote_bad_device_decision", "device_id": d.DeviceID}})
			return 1
		}
		via = hostVia(onHost, map[string]string{"via": "phone", "device_id": d.DeviceID, "method": d.Method})
		fmt.Fprintf(os.Stderr, "approved on phone %s (%s)\n", v.Phones[d.DeviceID].Name, d.DeviceID)
	}
	crec, ok := v.Capabilities[match.CapabilityID]
	if !ok {
		fmt.Fprintln(os.Stderr, "dop approve-remote: capability record missing from vault")
		return 1
	}
	if crec.Status != capability.RecordStatusActive {
		fmt.Fprintf(os.Stderr, "dop approve-remote: capability is %s, not active\n", crec.Status)
		return 1
	}
	if crec.Binding == nil || crec.Binding.Kind != vault.BindingKindPIN {
		fmt.Fprintln(os.Stderr, "dop approve-remote: capability is not PIN-bound")
		return 1
	}
	if crec.Binding.Pubkey != "" {
		fmt.Fprintln(os.Stderr, "dop approve-remote: capability already claimed")
		return 1
	}

	// Verify the staged bundle exists and its hash matches what the
	// agent claimed.
	_, stagedBundle, err := remoteclaim.ReadOne(paths, match.LookupID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: read staged bundle: %v\n", err)
		return 1
	}
	if capability.HashBundle(stagedBundle) != match.NewBundleHash {
		fmt.Fprintln(os.Stderr, "dop approve-remote: staged bundle hash does not match request — refusing")
		return 1
	}

	// Sync generation counter up to the agent's chosen new gen.
	if v.Generations == nil {
		v.Generations = map[string]uint64{}
	}
	if match.NewGeneration > v.Generations[crec.Subject] {
		v.Generations[crec.Subject] = match.NewGeneration
	} else {
		fmt.Fprintf(os.Stderr,
			"dop approve-remote: staged gen %d is not ahead of vault gen %d — refusing\n",
			match.NewGeneration, v.Generations[crec.Subject])
		return 1
	}

	claimedAt := time.Now().UTC().Truncate(time.Second)
	crec.Generation = match.NewGeneration
	crec.BundleHash = match.NewBundleHash
	crec.Binding = &vault.Binding{
		Kind:      vault.BindingKindPIN,
		Pubkey:    match.Pubkey,
		KeyType:   match.EffectiveKeyType(),
		ClaimedAt: claimedAt,
	}
	rec := vaultCapability2Record(crec, match.CapabilityID)
	// P-256 binding: seal EnvWrapped now so direct availability
	// (add-grant / remove-grant / rotate, bearer-free exec) works from
	// the first `dop pull` instead of after a manual `dop token reseal`.
	if match.EffectiveKeyType() == vault.KeyTypeP256 {
		wrapped, err := sealEnvWrapped(v, &rec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dop approve-remote: seal env: %v\n", err)
			return 1
		}
		rec.EnvWrapped = wrapped
	}
	if err := signRecordViaDaemon(client, &rec); err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: sign: %v\n", err)
		return 1
	}
	putCapability(v, match.CapabilityID, rec)

	// Swap the bundle into place.
	finalBundle := filepath.Join(paths.Vault, "capabilities", match.LookupID+".bundle")
	if err := os.WriteFile(finalBundle, stagedBundle, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: swap bundle: %v\n", err)
		return 1
	}
	if err := writeRecordSidecar(paths, rec); err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: write sidecar: %v\n", err)
		return 1
	}
	if err := saveVaultViaDaemon(client, paths, vaultPath, v); err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: save vault: %v\n", err)
		return 1
	}

	// Clean pending files + push.
	if err := remoteclaim.Delete(paths, match.LookupID); err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: cleanup: %v (non-fatal)\n", err)
	}
	if err := gitCommitPushApproveRemote(paths, match.LookupID); err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: git push failed (%v) — run `dop push` manually\n", err)
	}

	audit.Append(paths, audit.Event{
		Kind:     audit.EventClaim,
		Subject:  match.Subject,
		LookupID: match.LookupID,
		Actor:    match.Pubkey,
		Extra:    withVia(map[string]string{"remote": "true", "host": match.Host, "generation": fmt.Sprintf("%d", match.NewGeneration)}, via),
	})

	fmt.Fprintf(os.Stderr, "dop approve-remote: approved %s (agent %s can now `dop pull` + exec)\n",
		match.Subject, match.Host)
	_ = hex.EncodeToString // keep import
	return 0
}

// remoteClaimPassphraseGate asks and checks the approval passphrase for
// a remote claim; non-zero = refused.
func remoteClaimPassphraseGate(paths *config.Paths, match *remoteclaim.Request, fromStdin bool) int {
	pass, err := readPassphrase(approvalcard.Passphrase+": ", fromStdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: %v\n", err)
		return 1
	}
	ok, err := approval.Verify(paths, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote: %v\n", err)
		return 1
	}
	if !ok {
		fmt.Fprintln(os.Stderr, "dop approve-remote: incorrect passphrase")
		audit.Append(paths, audit.Event{
			Kind:     audit.EventClaimDenied,
			Subject:  match.Subject,
			LookupID: match.LookupID,
			Extra:    map[string]string{"reason": "remote_bad_passphrase"},
		})
		return 1
	}
	return 0
}

func withVia(m, via map[string]string) map[string]string {
	for k, v := range via {
		m[k] = v
	}
	return m
}

// runRejectRemote drops a staged remote claim: pending files removed,
// committed, pushed. No passphrase — rejecting is safe. The agent's
// local key becomes an orphan; `dop agent sweep` on that host cleans it.
func runRejectRemote(paths *config.Paths, match *remoteclaim.Request, onHost bool) int {
	if err := remoteclaim.Delete(paths, match.LookupID); err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote --reject: %v\n", err)
		return 1
	}
	dir := paths.Vault
	rel := filepath.Join("pending-remote-claims", match.LookupID)
	if err := runGit(os.Stderr, dir, "add", "-A", rel+".bundle", rel+".json"); err == nil {
		if err := runGit(os.Stderr, dir, "commit", "-m", fmt.Sprintf("dop: reject remote claim %s", match.LookupID[:12])); err == nil {
			if err := runGit(os.Stderr, dir, "push"); err != nil {
				fmt.Fprintf(os.Stderr, "dop approve-remote --reject: git push failed (%v) — run `dop push` manually\n", err)
			}
		}
	}
	audit.Append(paths, audit.Event{
		Kind:     audit.EventClaimDenied,
		Subject:  match.Subject,
		LookupID: match.LookupID,
		Extra:    hostVia(onHost, map[string]string{"reason": "remote_rejected", "host": match.Host}),
	})
	fmt.Fprintf(os.Stderr, "dop approve-remote: rejected %s (host %s)\n", match.Subject, match.Host)
	return 0
}

func runApproveRemoteList(paths *config.Paths) int {
	all, err := remoteclaim.List(paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop approve-remote --list: %v\n", err)
		return 1
	}
	uses, _ := remoteuse.ListRequests(paths)
	if len(all) == 0 && len(uses) == 0 {
		fmt.Println("(no pending remote claims or lease requests)")
		return 0
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "KIND\tSUBJECT\tHOST\tKEY\tPUBKEY\tREQUESTED\tSTATE")
	now := time.Now()
	for _, r := range all {
		state := "pending"
		if now.After(r.ExpiresAt) {
			state = "expired"
		}
		fmt.Fprintf(w, "claim\t%s\t%s\t%s\t%s…\t%s\t%s\n",
			r.Subject, r.Host, r.EffectiveKeyType(), shortPub(r.Pubkey),
			r.RequestedAt.Format(time.RFC3339), state)
	}
	for _, r := range uses {
		state := "pending"
		if now.After(r.ExpiresAt) {
			state = "expired"
		} else if _, err := remoteuse.ReadLease(paths, r.RequestID); err == nil {
			state = "answered"
		}
		key, pub := "unsigned", "-"
		if r.SignerPubkey != "" {
			key, pub = r.SignerKeyType, shortPub(r.SignerPubkey)+"…"
		}
		fmt.Fprintf(w, "lease\t%s\t%s\t%s\t%s\t%s\t%s  (id %s, agent %s)\n",
			r.Subject, r.Host, key, pub, r.RequestedAt.Format(time.RFC3339), state, r.RequestID[:8], r.AgentName)
	}
	_ = w.Flush()
	return 0
}

func shortPub(p string) string {
	if len(p) > 12 {
		return p[:12]
	}
	return p
}

// gitCommitPushApproveRemote commits the bundle overwrite + record
// change + pending-cleanup and pushes. Errors are surfaced to stderr
// so a wedged operation is diagnosable.
func gitCommitPushApproveRemote(paths *config.Paths, lookupID string) error {
	dir := paths.Vault
	if err := runGit(os.Stderr, dir, "add", "-A", "."); err != nil {
		return fmt.Errorf("git add: %w", err)
	}
	msg := fmt.Sprintf("dop: approve remote claim %s", lookupID[:12])
	// Allow-empty is defensive: if syncSidecars produced no diff on this
	// specific path, we still want a commit for provenance.
	if err := runGit(os.Stderr, dir, "commit", "-m", msg, "--allow-empty"); err != nil {
		return fmt.Errorf("git commit: %w", err)
	}
	return runGit(os.Stderr, dir, "push")
}

// keep the strings import used implicitly
var _ = strings.ToLower
