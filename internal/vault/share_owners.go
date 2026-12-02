package vault

import (
	"sort"
	"strings"
)

// ShareOwnership makes pub a co-owner of everything any admin in from
// may act on: each protected integration, and each grant that carries a
// lock of its own (a grant locked by someone other than its
// integration's protector, or locked on an open integration). Grants
// that only copy their integration's lock follow it already
// (GrantProtection). It returns the names it changed, sorted.
//
// Used when an admin adds another machine of theirs (dop-6ll): the
// phone or a second Mac then leases the same protected grants.
func (v *Vault) ShareOwnership(from []string, pub string) (integrations, grants []string) {
	pub = strings.TrimSpace(pub)
	if pub == "" {
		return nil, nil
	}
	ownsAny := func(set []string) bool {
		for _, f := range from {
			if f != "" && ownedBy(set, f) {
				return true
			}
		}
		return false
	}
	for k, in := range v.Integrations {
		if !in.Protected || in.OwnedBy(pub) || !ownsAny(in.OwnerSet()) {
			continue
		}
		in.Owners = append(in.Owners, pub)
		v.Integrations[k] = in
		integrations = append(integrations, k)
	}
	for id, g := range v.Grants {
		if !g.Protected || g.OwnedBy(pub) || !ownsAny(g.OwnerSet()) {
			continue
		}
		var in Integration
		if k, ok := v.FindIntegrationKey(g.Integration); ok {
			in = v.Integrations[k]
		}
		if in.Protected && strings.EqualFold(g.Owner, in.Owner) {
			continue // a copy of the integration's lock: done above
		}
		g.Owners = append(g.Owners, pub)
		v.Grants[id] = g
		grants = append(grants, id)
	}
	sort.Strings(integrations)
	sort.Strings(grants)
	return integrations, grants
}

// DropOwner removes pub from every co-owner list (integrations and
// grants). The protector (Owner) is never touched: removing that admin
// leaves the lock to the other owners as before. Returns how many lists
// changed.
func (v *Vault) DropOwner(pub string) int {
	if strings.TrimSpace(pub) == "" {
		return 0
	}
	n := 0
	drop := func(list []string) ([]string, bool) {
		var kept []string
		hit := false
		for _, o := range list {
			if strings.EqualFold(strings.TrimSpace(o), strings.TrimSpace(pub)) {
				hit = true
				continue
			}
			kept = append(kept, o)
		}
		return kept, hit
	}
	for k, in := range v.Integrations {
		if kept, hit := drop(in.Owners); hit {
			in.Owners = kept
			v.Integrations[k] = in
			n++
		}
	}
	for id, g := range v.Grants {
		if kept, hit := drop(g.Owners); hit {
			g.Owners = kept
			v.Grants[id] = g
			n++
		}
	}
	return n
}
