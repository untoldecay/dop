// `dop phone` — pair, list, remove and test phone approvers (dop-cd4.1,
// dop-ios docs/PROTOCOL.md). A paired phone gets the open lease and
// remote-claim questions sealed to its key through the relay; its
// signed answer stands in for the approval passphrase, because pairing
// it took that passphrase.

package dopcli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mdp/qrterminal/v3"

	"github.com/fray/dop/internal/admin"
	"github.com/fray/dop/internal/approval"
	"github.com/fray/dop/internal/approvalcard"
	"github.com/fray/dop/internal/audit"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/phone"
	"github.com/fray/dop/internal/userprefs"
	"github.com/fray/dop/internal/vault"
)

const phoneUsage = `usage:
  dop phone pair [--relay URL] [--name LABEL]   pair a phone (QR + link; needs the approval passphrase)
  dop phone list                                 list paired phones
  dop phone remove <id|name>                     unpair a phone (needs the approval passphrase)
  dop phone test [<id|name>] [--wait 5m]         send a test card, wait for the signed answer
  dop phone make-admin <id|name>                 make a paired phone an admin of its own (the pair flow runs it)`

func runPhone(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, phoneUsage)
		return 2
	}
	switch args[0] {
	case "pair":
		return runPhonePair(args[1:])
	case "list", "ls":
		return runPhoneList(args[1:])
	case "remove", "rm":
		return runPhoneRemove(args[1:])
	case "test":
		return runPhoneTest(args[1:])
	case "make-admin":
		return runPhoneMakeAdmin(args[1:])
	case "__store-pairing":
		return runPhoneStorePairing()
	case "help", "-h", "--help":
		fmt.Println(phoneUsage)
		return 0
	}
	fmt.Fprintf(os.Stderr, "dop phone: unknown subcommand %q\n%s\n", args[0], phoneUsage)
	return 2
}

// phoneRelayURL: --relay, else DOP_PHONE_RELAY, else the phone_relay
// preference.
func phoneRelayURL(paths *config.Paths, flagVal string) string {
	return phone.RelayURL(flagVal, userprefs.Load(paths).PhoneRelay)
}

// phoneVaultLabel names this admin Mac / vault on the phone's cards.
func phoneVaultLabel() string { return phone.VaultLabel() }

// findPhone resolves an id, an id prefix or a name (case-insensitive).
func findPhone(v *vault.Vault, ref string) (string, vault.Phone, error) {
	if p, ok := v.Phones[ref]; ok {
		return ref, p, nil
	}
	var hits []string
	for id, p := range v.Phones {
		if strings.EqualFold(p.Name, ref) || (len(ref) >= 4 && strings.HasPrefix(id, strings.ToLower(ref))) {
			hits = append(hits, id)
		}
	}
	switch len(hits) {
	case 0:
		return "", vault.Phone{}, fmt.Errorf("no paired phone %q (dop phone list)", ref)
	case 1:
		return hits[0], v.Phones[hits[0]], nil
	}
	return "", vault.Phone{}, fmt.Errorf("%q matches %d phones — use the id", ref, len(hits))
}

func phoneFingerprint(p vault.Phone) string {
	s, err1 := phone.ParsePub(p.SigningPub)
	a, err2 := phone.ParsePub(p.AgreementPub)
	if err1 != nil || err2 != nil {
		return "?"
	}
	return phone.Fingerprint(s, a)
}

// approvalGate asks the approval passphrase and checks it.
func approvalGate(paths *config.Paths, fromStdin bool, tries int) error {
	if !approval.Configured(paths) {
		return errors.New("no approval passphrase set — run `dop admin set-approval`")
	}
	if fromStdin {
		tries = 1
	}
	for i := 0; i < tries; i++ {
		pass, err := readPassphrase(approvalcard.Passphrase+": ", fromStdin)
		if err != nil {
			return err
		}
		ok, err := approval.Verify(paths, pass)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		fmt.Fprintln(os.Stderr, "incorrect passphrase")
	}
	return errors.New("incorrect passphrase")
}

func runPhonePair(args []string) int {
	fs := flag.NewFlagSet("phone pair", flag.ExitOnError)
	relayFlag := fs.String("relay", "", "relay base URL (default: DOP_PHONE_RELAY, else the phone_relay preference)")
	name := fs.String("name", "", "label to store for the phone (default: the name the phone sends)")
	fromStdin := fs.Bool("passphrase-stdin", false, "read the approval passphrase from stdin")
	wait := fs.Duration("wait", 10*time.Minute, "how long to wait for the phone (the relay keeps the slot 10 minutes)")
	_ = fs.Parse(args)
	fail := func(err error) int { fmt.Fprintf(os.Stderr, "dop phone pair: %v\n", err); return 1 }

	// The approval passphrase is asked after the phone answers: check
	// it can be asked at all before opening a slot (dop-clw).
	if err := passphraseInput(*fromStdin); err != nil {
		return fail(err)
	}
	paths, _ := config.Resolve()
	relayURL := phoneRelayURL(paths, *relayFlag)
	if relayURL == "" {
		return fail(errors.New("no relay — pass --relay URL, set DOP_PHONE_RELAY, or set phone_relay in the preferences"))
	}
	client, err := requireAdminSession(paths)
	if err != nil {
		return fail(err)
	}
	if !approval.Configured(paths) {
		return fail(errors.New("no approval passphrase set — run `dop admin set-approval`"))
	}
	signer, err := adminCardSigner(client)
	if err != nil {
		return fail(err)
	}
	ctx := context.Background()
	sess, err := phone.StartPairing(ctx, relayURL, phoneVaultLabel(), signer.pub)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintln(os.Stderr, "Scan with DOP on your iPhone (or paste the link into the app):")
	fmt.Fprintln(os.Stderr)
	qrterminal.GenerateHalfBlock(sess.Link, qrterminal.L, os.Stderr)
	fmt.Fprintln(os.Stderr)
	fmt.Fprintf(os.Stderr, "link: %s\n", sess.Link)
	fmt.Fprintln(os.Stderr, "waiting for the phone…")

	refuse := func(err error) int {
		_ = sess.Confirm(ctx, false)
		return fail(err)
	}
	resp, err := sess.Wait(ctx, time.Now().Add(*wait), envDuration("DOP_PHONE_POLL", time.Second), func(err error) {
		fmt.Fprintf(os.Stderr, "  (relay: %v — retrying)\n", err)
	})
	if err != nil {
		return fail(err)
	}
	keys, err := sess.Verify(resp)
	if err != nil {
		return refuse(err)
	}
	label := phone.Label(resp, *name)
	fmt.Fprintln(os.Stderr)
	fmt.Fprintf(os.Stderr, "Phone:        %s\n", label)
	fmt.Fprintf(os.Stderr, "Device id:    %s\n", resp.DeviceID)
	fmt.Fprintf(os.Stderr, "Fingerprint:  %s   ← must match the one on the phone\n", keys.Fingerprint)
	fmt.Fprintln(os.Stderr, "Its signed answers will approve lease requests and remote claims, like the approval passphrase.")
	if err := approvalGate(paths, *fromStdin, 3); err != nil {
		return refuse(err)
	}
	if err := storePairedPhone(client, paths, sess.RelayURL, label, resp, keys); err != nil {
		return refuse(err)
	}
	if err := sess.Confirm(ctx, true); err != nil {
		fmt.Fprintf(os.Stderr, "dop phone pair: stored, but the relay did not take the confirmation (%v) — the phone may show it as pending\n", err)
	}
	fmt.Fprintf(os.Stderr, "dop phone pair: paired %s (%s). Try it: dop phone test\n", label, resp.DeviceID)
	rememberPairRelay(paths, *relayFlag, sess.RelayURL)
	return 0
}

// rememberPairRelay saves a relay passed with --relay as the phone_relay
// preference once a pairing succeeded, so the next one needs no flag.
// A relay from DOP_PHONE_RELAY or the preference itself is left alone.
func rememberPairRelay(paths *config.Paths, flagVal, used string) {
	if flagVal == "" {
		return
	}
	saved, err := userprefs.RememberPhoneRelay(paths, used)
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "dop phone pair: could not save the relay as the phone_relay preference: %v\n", err)
	case saved:
		fmt.Fprintf(os.Stderr, "dop phone pair: saved %s as the phone_relay preference\n", used)
	}
}

// storePairedPhone saves a verified phone in the vault and audits it.
// Callers have checked the approval passphrase; the relay is confirmed
// after it (or refused when it fails).
func storePairedPhone(client *admin.Client, paths *config.Paths, relayURL, label string, resp *phone.PairResponse, keys phone.PairedKeys) error {
	v, vaultPath, err := loadVaultViaDaemon(client, paths)
	if err != nil {
		return err
	}
	st, err := client.Status()
	if err != nil {
		return err
	}
	if v.Phones == nil {
		v.Phones = map[string]vault.Phone{}
	}
	_, replaced := v.Phones[resp.DeviceID]
	v.Phones[resp.DeviceID] = vault.Phone{Name: label, SigningPub: resp.SigningPub, AgreementPub: resp.AgreementPub,
		RelayURL: relayURL, InboxToken: resp.InboxToken, PairedAt: time.Now().UTC().Truncate(time.Second), PairedBy: st.AdminPubkey}
	if err := saveVaultViaDaemon(client, paths, vaultPath, v); err != nil {
		return err
	}
	audit.Append(paths, audit.Event{Kind: audit.EventPhonePaired, Subject: label,
		Extra: map[string]string{"device_id": resp.DeviceID, "fingerprint": keys.Fingerprint, "relay": relayURL, "replaced": fmt.Sprint(replaced)}})
	return nil
}

// runPhoneStorePairing is the TUI's save step (hidden): stdin is the
// approval passphrase, a newline, then a phoneStoreReq. It checks the
// passphrase and the response, stores the phone; the TUI confirms the
// relay itself once this succeeds (and refuses it when the operator
// gives up).
func runPhoneStorePairing() int {
	fail := func(err error) int { fmt.Fprintf(os.Stderr, "dop phone pair: %v\n", err); return 1 }
	paths, _ := config.Resolve()
	client, err := requireAdminSession(paths)
	if err != nil {
		return fail(err)
	}
	if err := approvalGate(paths, true, 1); err != nil {
		return fail(err)
	}
	var req phone.StoreRequest
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		return fail(fmt.Errorf("pairing request: %w", err))
	}
	keys, err := req.Response.Verify(req.PairID, req.Secret)
	if err != nil {
		return fail(err)
	}
	label := phone.Label(&req.Response, req.Name)
	if err := storePairedPhone(client, paths, strings.TrimRight(req.RelayURL, "/"), label, &req.Response, keys); err != nil {
		return fail(err)
	}
	fmt.Println(req.Response.DeviceID)
	return 0
}

func runPhoneList(args []string) int {
	fs := flag.NewFlagSet("phone list", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "JSON output (no tokens)")
	_ = fs.Parse(args)
	paths, _ := config.Resolve()
	client, err := requireAdminSession(paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop phone list: %v\n", err)
		return 1
	}
	v, _, err := loadVaultViaDaemon(client, paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop phone list: %v\n", err)
		return 1
	}
	ids := make([]string, 0, len(v.Phones))
	for id := range v.Phones {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if *asJSON {
		type row struct {
			DeviceID    string `json:"device_id"`
			Name        string `json:"name"`
			Fingerprint string `json:"fingerprint"`
			Relay       string `json:"relay_url"`
			PairedAt    string `json:"paired_at"`
			PairedBy    string `json:"paired_by"`
		}
		out := []row{}
		for _, id := range ids {
			p := v.Phones[id]
			out = append(out, row{id, p.Name, phoneFingerprint(p), p.RelayURL, phone.FormatTime(p.PairedAt), p.PairedBy})
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	if len(ids) == 0 {
		fmt.Println("(no paired phones — dop phone pair)")
		return 0
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "DEVICE ID\tNAME\tFINGERPRINT\tRELAY\tPAIRED")
	for _, id := range ids {
		p := v.Phones[id]
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", id, p.Name, phoneFingerprint(p), p.RelayURL, p.PairedAt.Local().Format("2006-01-02 15:04"))
	}
	_ = w.Flush()
	return 0
}

func runPhoneRemove(args []string) int {
	fs := flag.NewFlagSet("phone remove", flag.ExitOnError)
	fromStdin := fs.Bool("passphrase-stdin", false, "read the approval passphrase from stdin")
	pos := parseInterspersed(fs, args)
	fail := func(err error) int { fmt.Fprintf(os.Stderr, "dop phone remove: %v\n", err); return 1 }
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "usage: dop phone remove <id|name>")
		return 2
	}
	if err := passphraseInput(*fromStdin); err != nil {
		return fail(err)
	}
	paths, _ := config.Resolve()
	client, err := requireAdminSession(paths)
	if err != nil {
		return fail(err)
	}
	v, vaultPath, err := loadVaultViaDaemon(client, paths)
	if err != nil {
		return fail(err)
	}
	id, p, err := findPhone(v, pos[0])
	if err != nil {
		return fail(err)
	}
	fmt.Fprintf(os.Stderr, "Remove %s (%s, fingerprint %s)? Its answers stop counting.\n", p.Name, id, phoneFingerprint(p))
	if err := approvalGate(paths, *fromStdin, 3); err != nil {
		return fail(err)
	}
	delete(v.Phones, id)
	// dop-4rd — a phone that is an admin leaves the team with its
	// pairing: its deploy key, its admin entry, its co-ownership.
	mkey, m := v.PhoneMachine(id)
	if mkey != "" {
		m.Phone = ""
		v.Machines[mkey] = m
	}
	if err := saveVaultViaDaemon(client, paths, vaultPath, v); err != nil {
		return fail(err)
	}
	if m.DeployKey != "" {
		if err := ghDeleteDeployKey(m.DeployKey); err != nil {
			fmt.Fprintf(os.Stderr, "dop phone remove: deploy key %s: %v — delete it on GitHub (repo Settings › Deploy keys)\n", m.DeployKey, err)
		} else {
			fmt.Fprintf(os.Stderr, "dop phone remove: deploy key removed from GitHub\n")
		}
	}
	if m.Admin != "" {
		if rc := runTeamRemove([]string{"--name", m.Admin, "--force"}); rc != 0 {
			fmt.Fprintf(os.Stderr, "dop phone remove: the phone's admin entry %s is still in the team: dop team remove --name %s --force\n", m.Admin, m.Admin)
		}
	}
	audit.Append(paths, audit.Event{Kind: audit.EventPhoneRemoved, Subject: p.Name, Extra: map[string]string{"device_id": id}})
	// Nothing to tell the relay: it only knows the device, and the
	// device unpairs itself (DELETE /v1/devices needs its own token).
	fmt.Fprintf(os.Stderr, "dop phone remove: removed %s. Delete the pairing in the app too.\n", p.Name)
	return 0
}

// parseInterspersed parses flags placed before or after positionals
// (`remove NAME --passphrase-stdin`) and returns the positionals.
func parseInterspersed(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			return pos
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func runPhoneTest(args []string) int {
	fs := flag.NewFlagSet("phone test", flag.ExitOnError)
	wait := fs.Duration("wait", 5*time.Minute, "how long to wait for the answer")
	pos := parseInterspersed(fs, args)
	fail := func(err error) int { fmt.Fprintf(os.Stderr, "dop phone test: %v\n", err); return 1 }
	paths, _ := config.Resolve()
	client, err := requireAdminSession(paths)
	if err != nil {
		return fail(err)
	}
	v, _, err := loadVaultViaDaemon(client, paths)
	if err != nil {
		return fail(err)
	}
	targets := map[string]vault.Phone{}
	if len(pos) > 0 {
		id, p, err := findPhone(v, pos[0])
		if err != nil {
			return fail(err)
		}
		targets[id] = p
	} else {
		targets = v.Phones
	}
	if len(targets) == 0 {
		return fail(errors.New("no paired phones — dop phone pair"))
	}
	signer, err := adminCardSigner(client)
	if err != nil {
		return fail(err)
	}

	type sent struct {
		id     string
		p      vault.Phone
		card   phone.Card
		itemID string
		done   bool
	}
	ctx := context.Background()
	now := time.Now()
	idb := make([]byte, 8)
	_, _ = rand.Read(idb)
	reqID := "test:" + hex.EncodeToString(idb)
	host := phoneVaultLabel()
	var out []*sent
	for id, p := range targets {
		card := phone.Card{V: 1, RequestID: reqID, Kind: phone.KindTest, Title: "Test", Subject: "phone test",
			Who: "dop phone test", Where: host, Effect: "Nothing happens. This checks that the phone gets, opens and signs a request.",
			Options: []string{}, Risk: phone.RiskRoutine, Nonce: phone.NewNonce(), IssuedAt: phone.FormatTime(now),
			ExpiresAt: phone.FormatTime(now.Add(*wait)), Vault: host}
		itemID, err := forwardCard(ctx, id, p, card, signer)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %s: %v\n", p.Name, err)
			continue
		}
		audit.Append(paths, audit.Event{Kind: audit.EventPhoneForwarded, Subject: card.Subject,
			Extra: map[string]string{"device_id": id, "kind": phone.KindTest, "id": reqID}})
		fmt.Fprintf(os.Stderr, "sent a test card to %s (%s) — approve or deny it on the phone\n", p.Name, id)
		out = append(out, &sent{id: id, p: p, card: card, itemID: itemID})
	}
	if len(out) == 0 {
		return fail(errors.New("could not reach any phone's relay"))
	}
	rc := 1
	deadline := now.Add(*wait)
	for left := len(out); left > 0 && time.Now().Before(deadline); {
		for _, s := range out {
			if s.done {
				continue
			}
			d, err := phone.NewRelay(s.p.RelayURL).GetDecision(ctx, s.itemID, s.p.InboxToken)
			if err != nil {
				if errors.Is(err, phone.ErrGone) {
					fmt.Fprintf(os.Stderr, "  %s: the relay dropped the card (expired)\n", s.p.Name)
					s.done, left = true, left-1
				}
				continue
			}
			if d == nil {
				continue
			}
			s.done, left = true, left-1
			result, err := checkForwarded(*d, s.id, s.p, s.card)
			if err != nil {
				fmt.Printf("%s: answer REFUSED — %v\n", s.p.Name, err)
			} else {
				fmt.Printf("%s: %s — signature verified (method %s, decided %s)\n", s.p.Name, d.Decision, d.Method, d.DecidedAt)
				rc = 0
			}
			audit.Append(paths, audit.Event{Kind: audit.EventPhoneDecision, Subject: s.card.Subject,
				Extra: map[string]string{"device_id": s.id, "method": d.Method, "result": result, "kind": phone.KindTest}})
		}
		if left > 0 {
			time.Sleep(envDuration("DOP_PHONE_POLL", 2*time.Second))
		}
	}
	for _, s := range out {
		if !s.done {
			fmt.Printf("%s: no answer within %s\n", s.p.Name, approvalcard.Human(*wait))
			_ = phone.NewRelay(s.p.RelayURL).DeleteItem(ctx, s.itemID, s.p.InboxToken)
		}
	}
	return rc
}

// cardSigner signs cards with this admin's ed25519 key, inside the
// daemon (the key never leaves it).
type cardSigner struct {
	pub  []byte
	sign func([]byte) ([]byte, error)
}

func adminCardSigner(client *admin.Client) (*cardSigner, error) {
	st, err := client.Status()
	if err != nil {
		return nil, err
	}
	pub, err := hex.DecodeString(st.AdminPubkey)
	if err != nil || len(pub) != 32 {
		return nil, errors.New("admin session has no ed25519 key")
	}
	return &cardSigner{pub: pub, sign: client.Sign}, nil
}

// forwardCard signs a card (§3.1), seals it to one phone and posts it
// to its inbox.
func forwardCard(ctx context.Context, deviceID string, p vault.Phone, card phone.Card, s *cardSigner) (string, error) {
	if s == nil {
		return "", errors.New("no admin key to sign the card")
	}
	apub, err := phone.ParsePub(p.AgreementPub)
	if err != nil {
		return "", err
	}
	cb, err := card.Marshal()
	if err != nil {
		return "", err
	}
	pt, err := phone.SignCard(cb, s.pub, s.sign)
	if err != nil {
		return "", err
	}
	env, err := phone.Seal(apub, pt)
	if err != nil {
		return "", err
	}
	return phone.NewRelay(p.RelayURL).PostInbox(ctx, deviceID, p.InboxToken, card.ExpiresAt, env)
}

// checkForwarded runs PROTOCOL §4 against the card this Mac forwarded:
// device, signature, request id, nonce, choice, time window. The result
// string is what the audit log records.
func checkForwarded(d phone.Decision, deviceID string, p vault.Phone, card phone.Card) (string, error) {
	if d.DeviceID != deviceID {
		return "refused: wrong device", errors.New("answer came from another device")
	}
	spub, err := phone.ParsePub(p.SigningPub)
	if err != nil {
		return "refused: bad stored key", err
	}
	issued, _ := phone.ParseTime(card.IssuedAt)
	exp, _ := phone.ParseTime(card.ExpiresAt)
	if err := d.Check(spub, phone.Expect{RequestID: card.RequestID, Nonce: card.Nonce, Options: card.Options, IssuedAt: issued, ExpiresAt: exp}); err != nil {
		return "refused: " + err.Error(), err
	}
	return d.Decision, nil
}

// verifyDeviceDecision is approve-remote's own check of a decision
// file (it never trusts the watcher): the device is a paired phone in
// the vault, the signature verifies against its key, the request id is
// this request, the choice is allowed, decided_at sits in the request's
// lifetime. The forwarded card's nonce is only known to the watcher, so
// it is covered by the signature but not compared here.
func verifyDeviceDecision(v *vault.Vault, file, requestID string, options []string, requestedAt, expiresAt time.Time) (phone.Decision, error) {
	var d phone.Decision
	raw, err := os.ReadFile(file)
	if err != nil {
		return d, fmt.Errorf("device decision: %w", err)
	}
	if len(raw) > 64<<10 {
		return d, errors.New("device decision: file too large")
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return d, fmt.Errorf("device decision: %w", err)
	}
	if d.Decision != phone.Approve {
		return d, fmt.Errorf("device decision is %q — a denial goes through --reject", d.Decision)
	}
	p, ok := v.Phones[d.DeviceID]
	if !ok {
		return d, fmt.Errorf("device %q is not a paired phone in this vault", d.DeviceID)
	}
	spub, err := phone.ParsePub(p.SigningPub)
	if err != nil {
		return d, fmt.Errorf("paired phone %s: %w", d.DeviceID, err)
	}
	if err := d.Check(spub, phone.Expect{RequestID: requestID, Options: options, IssuedAt: requestedAt, ExpiresAt: expiresAt}); err != nil {
		return d, fmt.Errorf("device decision refused: %w", err)
	}
	return d, nil
}
