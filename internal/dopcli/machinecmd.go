// `dop team __machine` (hidden, dop-c6l.5): the machine records the
// TUI's Devices hub lists.
//
//	record-joined     record the machines that joined with this admin's
//	                  shared identity (their signed notes in
//	                  pending-admin-invites/), then delete the notes
//	mine <entry>      mark team entry <entry> as one of this admin's
//	                  machines (one that joined before records existed)
//	forget <machine>  drop a shared-identity machine record (the key is
//	                  shared: this does not cut the machine off), or one
//	                  whose team entry is already gone
//
// A separate-identity machine is removed with `dop team remove`, which
// drops its record too.

package dopcli

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fray/dop/internal/admininvite"
	"github.com/fray/dop/internal/config"
	"github.com/fray/dop/internal/vault"
)

func runTeamMachine(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: dop team __machine <record-joined|mine <team entry>|forget <machine>>")
		return 2
	}
	fail := func(err error) int { fmt.Fprintf(os.Stderr, "dop team machine: %v\n", err); return 1 }
	paths, err := config.Resolve()
	if err != nil {
		return fail(err)
	}
	client, err := requireAdminSession(paths)
	if err != nil {
		return fail(err)
	}
	st, err := client.Status()
	if err != nil {
		return fail(err)
	}
	v, vp, err := loadVaultViaDaemon(client, paths)
	if err != nil {
		return fail(err)
	}
	var msg string
	var notes []string
	switch {
	case args[0] == "record-joined" && len(args) == 1:
		msg, notes, err = recordJoinedMachines(paths, v, st.AdminPubkey)
		if err == nil && len(notes) == 0 {
			fmt.Fprintln(os.Stderr, "dop team machine: no machine joined with this identity is waiting")
			return 0
		}
	case args[0] == "mine" && len(args) == 2:
		msg, err = markMachine(v, args[1], st.AdminPubkey)
	case args[0] == "forget" && len(args) == 2:
		msg, err = forgetMachine(v, args[1], st.AdminPubkey)
	default:
		fmt.Fprintln(os.Stderr, "usage: dop team __machine <record-joined|mine <team entry>|forget <machine>>")
		return 2
	}
	if err != nil {
		return fail(err)
	}
	if err := saveVaultViaDaemon(client, paths, vp, v); err != nil {
		return fail(err)
	}
	// The notes go once the vault has the machines (a failed save keeps
	// them for the next try).
	for _, id := range notes {
		_ = admininvite.DeleteJoined(paths, id)
	}
	if len(notes) > 0 {
		autoPushVault(paths)
	}
	fmt.Fprintln(os.Stderr, "dop team machine: "+msg)
	return 0
}

// recordJoinedMachines records the machines whose join notes are signed
// by this admin's key (the shared identity) and returns the note ids to
// delete once the vault is saved. Notes signed by another admin are left
// for that admin's session.
func recordJoinedMachines(paths *config.Paths, v *vault.Vault, me string) (string, []string, error) {
	notes, err := admininvite.ListJoined(paths)
	if err != nil {
		return "", nil, err
	}
	var ids, names []string
	for _, j := range notes {
		r := j.Response
		if !strings.EqualFold(r.Ed25519Pubkey, me) {
			continue
		}
		if err := r.Verify(); err != nil {
			fmt.Fprintf(os.Stderr, "dop team machine: skipped the note of invite %s: %v\n", r.InviteID, err)
			continue
		}
		name := j.Name
		if name == "" {
			name = strings.TrimSuffix(r.Host, ".local")
		}
		names = append(names, v.PutMachine(name, vault.Machine{Owner: v.MachineOwner(me), Hostname: r.Host,
			JoinedAt: r.RespondedAt, Shared: true, Invite: r.InviteID}))
		ids = append(ids, r.InviteID)
	}
	return "recorded " + strings.Join(names, ", "), ids, nil
}

// markMachine records team entry as one of this admin's machines.
func markMachine(v *vault.Vault, entry, me string) (string, error) {
	a, ok := v.Admins[entry]
	switch {
	case !ok:
		return "", fmt.Errorf("no team entry %q", entry)
	case a.Ed25519Pubkey == "":
		return "", fmt.Errorf("%s has no ed25519 key to tell its machine by", entry)
	case strings.EqualFold(a.Ed25519Pubkey, me):
		return "", fmt.Errorf("%s is this admin's own entry: this machine is already listed", entry)
	}
	if m, ok := v.Machines[entry]; ok && m.Admin == entry {
		return "", fmt.Errorf("%s is already recorded as a machine", entry)
	}
	at := a.AddedAt
	if at.IsZero() {
		at = time.Now().UTC().Truncate(time.Second)
	}
	name := v.PutMachine(entry, vault.Machine{Owner: v.MachineOwner(me), JoinedAt: at, Admin: entry, Ed25519Pubkey: strings.ToLower(a.Ed25519Pubkey)})
	return "marked " + name + " as one of your machines", nil
}

// forgetMachine drops a shared-identity record of this admin's.
func forgetMachine(v *vault.Vault, name, me string) (string, error) {
	m, ok := v.Machines[name]
	switch {
	case !ok:
		return "", fmt.Errorf("no machine %q", name)
	case !m.Shared && m.Admin != "" && v.Admins[m.Admin].Ed25519Pubkey != "":
		return "", errors.New(name + " has its own identity: remove it with dop team remove --name " + m.Admin)
	case !strings.EqualFold(m.Owner, v.MachineOwner(me)):
		return "", errors.New(name + " is another admin's machine")
	}
	delete(v.Machines, name)
	return "forgot " + name + " (it shares your key: rotate your admin identity to cut it off)", nil
}
