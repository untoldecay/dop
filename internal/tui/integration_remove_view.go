// Integration remove (dop-c6l.7): the cascade preview before removing
// one or more credentials of an integration, or the whole integration.
// It opens over the integration (list row r, Info › Remove, Credentials
// tab r on the ticked credentials or the one under the cursor, the
// credential action Remove credential): which grants go, which bearers
// are resealed, which keep a stale env, which are left with no grant
// and are revoked. enter removes, esc returns to the integration.

package tui

import (
	"fmt"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/fray/dop/internal/vault"
)

const (
	irStepPreview = 0
	irStepRun     = 1
	irStepDone    = 2
)

type integrationRemoveView struct {
	wiz
	name   string
	integ  vault.Integration
	picked []string // credentials to remove, sorted
	whole  bool     // every credential: the integration goes too
	step   int
	err    string
	flash  string
	done   bool
	ok     bool // the removal ran

	previewGrants []string
	previewReseal []string // subjects
	previewStale  []string // subjects
	previewEmpty  []string // subjects
}

type integrationRemoveResultMsg struct{ err string }

// newIntegrationRemoveView previews removing picked from the
// integration name; picked nil means the whole integration.
func newIntegrationRemoveView(name string, it vault.Integration, picked []string, grants map[string]vault.Grant, caps map[string]vault.Capability) *integrationRemoveView {
	v := &integrationRemoveView{name: name, integ: it}
	if picked == nil {
		for tn := range it.Tokens {
			picked = append(picked, tn)
		}
	}
	v.picked = append([]string(nil), picked...)
	sort.Strings(v.picked)
	v.whole = len(v.picked) == len(it.Tokens)
	v.computePreview(grants, caps)
	return v
}

func (v *integrationRemoveView) Init() tea.Cmd { return nil }
func (v *integrationRemoveView) Done() bool    { return v.done }
func (v *integrationRemoveView) Flash() string { return v.flash }

// removedIntegration: the integration itself is gone.
func (v *integrationRemoveView) removedIntegration() bool { return v.ok && v.whole }

// computePreview fills the cascade preview from the loaded vault: the
// grants on the picked credentials (every grant on the integration when
// it has none), then each active bearer holding one of them.
func (v *integrationRemoveView) computePreview(grants map[string]vault.Grant, caps map[string]vault.Capability) {
	sel := map[string]bool{}
	for _, tn := range v.picked {
		sel[tn] = true
	}
	grantSet := map[string]bool{}
	for gid, g := range grants {
		if g.Integration != v.name && vault.NormalizeIntegrationName(g.Integration) != vault.NormalizeIntegrationName(v.name) {
			continue
		}
		if sel[g.Token] || len(v.integ.Tokens) == 0 {
			v.previewGrants = append(v.previewGrants, gid)
			grantSet[gid] = true
		}
	}
	sort.Strings(v.previewGrants)
	for _, c := range caps {
		if c.Status != "active" {
			continue
		}
		remaining, touched := 0, false
		for _, gid := range c.Grants {
			if grantSet[gid] {
				touched = true
			} else {
				remaining++
			}
		}
		switch {
		case !touched:
		case remaining == 0:
			v.previewEmpty = append(v.previewEmpty, c.Subject)
		case c.Binding != nil && c.Binding.KeyType == vault.KeyTypeP256:
			v.previewReseal = append(v.previewReseal, c.Subject)
		default:
			v.previewStale = append(v.previewStale, c.Subject)
		}
	}
	sort.Strings(v.previewReseal)
	sort.Strings(v.previewStale)
	sort.Strings(v.previewEmpty)
}

func (v *integrationRemoveView) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if ok, cmd := v.wizMsg(msg, false); ok {
		return v, cmd
	}
	switch mm := msg.(type) {
	case integrationRemoveResultMsg:
		if mm.err != "" {
			v.err = "Remove failed: " + cliErr(mm.err)
			v.step = irStepPreview
			return v, nil
		}
		v.ok, v.step = true, irStepDone
		v.flash = plural(len(v.picked), "credential") + " removed from " + v.name + "."
		if v.whole {
			v.flash = "Removed " + v.name + "."
		}
	case tea.KeyMsg:
		k := mm.String()
		switch v.step {
		case irStepRun:
			return v, nil
		case irStepDone:
			if k == "enter" || k == "esc" || k == "ctrl+c" {
				v.done = true
			}
			return v, nil
		}
		switch k {
		case "esc", "n", "N", "ctrl+c":
			v.done = true
		case "y", "Y", "enter":
			if cmd := v.locked(mm, &v.err); cmd != nil {
				return v, cmd
			}
			v.step, v.err = irStepRun, ""
			return v, tea.Batch(v.spinStart(), v.doRemove())
		}
	}
	return v, nil
}

// doRemove runs remove-token on the picked credentials: it cascades
// through the bearers and drops the integration once it has none left.
// An integration with no credential at all goes through remove --force.
func (v *integrationRemoveView) doRemove() tea.Cmd {
	args := []string{"integration", "remove-token", "--name", v.name}
	for _, tn := range v.picked {
		args = append(args, "--token", tn)
	}
	if len(v.picked) == 0 {
		args = []string{"integration", "remove", "--name", v.name, "--force"}
	}
	return func() tea.Msg {
		_, err := runDop("", args...)
		return integrationRemoveResultMsg{err: err}
	}
}

// previewBody is the confirm's body: the credentials that go, then one
// section per outcome.
func (v *integrationRemoveView) previewBody() []string {
	var body []string
	if len(v.picked) > 0 {
		body = append(append(body, mutedSt.Render("  "+plural(len(v.picked), "credential"))), upTo5(v.picked)...)
		body = append(body, "")
	}
	section := func(st lipgloss.Style, glyph, head string, names []string) {
		if len(names) > 0 {
			body = append(append(append(body, st.Render(glyph+" "+head)), upTo5(names)...), "")
		}
	}
	section(dangerSt, "!", plural(len(v.previewGrants), "grant")+" will be removed", v.previewGrants)
	section(okSt, "✓", plural(len(v.previewReseal), "bearer")+" will be resealed (env updated live)", v.previewReseal)
	section(dangerSt, "!", plural(len(v.previewStale), "bearer")+" will keep the removed env until re-issued (ed25519 bundle)", v.previewStale)
	section(dangerSt, "!", plural(len(v.previewEmpty), "bearer")+" will have no grant left and be revoked", v.previewEmpty)
	if len(v.previewGrants) == 0 {
		body = append(body, mutedSt.Render("  No grant uses them: no bearer changes."))
	}
	if v.whole {
		body = append(body, dangerSt.Render("! The integration is removed too: none of its credentials is left."))
	}
	return body
}

func (v *integrationRemoveView) title() string {
	short := ansi.Truncate(v.name, max(v.width-40, 16), "…")
	if v.whole {
		return "Remove integration " + short + "?"
	}
	return fmt.Sprintf("Remove %s from %s?", plural(len(v.picked), "credential"), short)
}

func (v *integrationRemoveView) View() string {
	switch v.step {
	case irStepRun:
		return v.running("Remove", "Removing from "+v.name+"…")
	case irStepDone:
		rows := [][2]string{{"integration", v.name}}
		if !v.whole {
			rows = append(rows, [2]string{"credentials", strings.Join(v.picked, ", ")})
		}
		t := "Credentials removed"
		if v.whole {
			t = "Integration removed"
		}
		return v.doneScreen(t, rows, "The vault is synced with the team.", "")
	}
	return v.confirmScreen(v.title(), v.previewBody(), "remove", v.err)
}
