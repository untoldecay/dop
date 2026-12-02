// `dop team share-owned --with NAME` (dop-6ll): make another machine of
// yours a co-owner of every protected integration and grant you own, so
// it can lease them while this machine is off (the phone as admin,
// dpi-dds). A device joining with `team invite --kind device` gets this
// at approval; this command catches up a machine that joined before.

package dopcli

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/fray/dop/internal/audit"
	"github.com/fray/dop/internal/config"
)

func runTeamShareOwned(args []string) int {
	fs := flag.NewFlagSet("team share-owned", flag.ExitOnError)
	with := fs.String("with", "", "the admin (team name) to make co-owner")
	pfromStdin := fs.Bool("passphrase-stdin", false, "read the approval passphrase from stdin")
	_ = fs.Parse(args)
	if *with == "" {
		fmt.Fprintln(os.Stderr, "usage: dop team share-owned --with NAME [--passphrase-stdin]")
		return 2
	}
	paths, _ := config.Resolve()
	client, err := requireAdminSession(paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop team share-owned: %v\n", err)
		return 1
	}
	v, vp, err := loadVaultViaDaemon(client, paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop team share-owned: %v\n", err)
		return 1
	}
	st, err := client.Status()
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop team share-owned: %v\n", err)
		return 1
	}
	pub, err := resolveAdminRef(v, *with)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dop team share-owned: %v\n", err)
		return 1
	}
	if strings.EqualFold(pub, st.AdminPubkey) {
		fmt.Fprintln(os.Stderr, "dop team share-owned: that is this machine")
		return 1
	}
	ints, grants := v.ShareOwnership([]string{st.AdminPubkey}, pub)
	if len(ints)+len(grants) == 0 {
		fmt.Fprintf(os.Stderr, "dop team share-owned: %s already co-owns everything you own\n", *with)
		return 0
	}
	if err := promptProtectionPassphrase(paths, "approval passphrase (share what you own with "+*with+"): ", *pfromStdin); err != nil {
		fmt.Fprintf(os.Stderr, "dop team share-owned: %v\n", err)
		return 1
	}
	if err := saveVaultViaDaemon(client, paths, vp, v); err != nil {
		fmt.Fprintf(os.Stderr, "dop team share-owned: %v\n", err)
		return 1
	}
	if err := gitAddCommitPush(paths.Vault, ".", "dop: "+*with+" co-owns what you own (share-owned)"); err != nil {
		fmt.Fprintf(os.Stderr, "dop team share-owned: git push: %v — run `dop push`\n", err)
	}
	audit.Append(paths, audit.Event{Kind: audit.EventProtectedOwners, Subject: *with,
		Extra: map[string]string{"added": *with, "integrations": strings.Join(ints, ","), "grants": strings.Join(grants, ","), "via": "share-owned"}})
	fmt.Fprintf(os.Stderr, "dop team share-owned: %s now co-owns %s\n", *with, strings.Join(append(ints, grants...), ", "))
	return 0
}
