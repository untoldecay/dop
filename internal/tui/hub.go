// Object hubs (dop-c6l): each admin menu primary opens one screen per
// object — Integrations, Agents, Devices, Team. A hub's first rows
// create (New integration, New identity, …); the object's list follows
// with its row actions. A create row (or a row action that needs a
// full flow, like removing a team member) opens that flow over the hub
// through the root, and the hub comes back, reloaded, when it is done.

package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// opener is a screen that asks the root to open a flow over it.
// takeOpen hands the flow over once (nil when there is none).
type opener interface {
	takeOpen() func(*rootModel) (tea.Model, tea.Cmd)
}

// flashSetter is a screen that shows the flash of a flow that was
// opened over it, once it is back.
type flashSetter interface{ SetFlash(string) }

// hubRow is one create row at the top of a hub.
type hubRow struct {
	label, hint string
	open        func(*rootModel) (tea.Model, tea.Cmd)
}

// hubHead is a hub's create rows. at is the focused row, -1 when the
// cursor sits in the list below. A hub opens with the first create row
// focused.
type hubHead struct {
	rows []hubRow
	at   int
	open func(*rootModel) (tea.Model, tea.Cmd) // set by enter, taken by the root
}

func newHubHead(rows ...hubRow) hubHead { return hubHead{rows: rows} }

// on: a create row has the cursor.
func (h *hubHead) on() bool { return h.at >= 0 && h.at < len(h.rows) }

// openFlow asks the root to open fn over the hub.
func (h *hubHead) openFlow(fn func(*rootModel) (tea.Model, tea.Cmd)) { h.open = fn }

func (h *hubHead) takeOpen() func(*rootModel) (tea.Model, tea.Cmd) {
	fn := h.open
	h.open = nil
	return fn
}

// toList moves the cursor from the create rows into the list.
func (h *hubHead) toList() { h.at = -1 }

// key routes k while the hub's list is on screen: n is the list's row
// count, cursor its cursor. It moves between the create rows and the
// list (down past the last create row enters the list, up from its
// first row leaves it) and opens a create row on enter. Keys a create
// row has no use for (row actions) are swallowed; esc, q, tab, g and ?
// stay the list's. Reports whether the key was the head's.
func (h *hubHead) key(k string, cursor *int, n int) bool {
	if len(h.rows) == 0 {
		return false
	}
	if !h.on() {
		if (k == "up" || k == "k") && *cursor <= 0 {
			h.at = len(h.rows) - 1
			return true
		}
		return false
	}
	switch k {
	case "up", "k":
		h.at = max(h.at-1, 0)
	case "down", "j":
		if h.at < len(h.rows)-1 {
			h.at++
		} else if n > 0 {
			h.at, *cursor = -1, 0
		}
	case "enter":
		h.open = h.rows[h.at].open
	case "esc", "q", "ctrl+c", "backspace", "tab", "shift+tab", "g", "?":
		return false
	}
	return true
}

// lines renders the create rows and a blank row under them; when a
// create row has the cursor, its hint goes on the status line.
func (h *hubHead) lines(st *status) []string {
	if len(h.rows) == 0 {
		return nil
	}
	// The hint starts in the lists' second column ("  " + nameColW + "  "):
	// "› + " / "  + " take 4, so the label is padded to nameColW-2.
	w := nameColW - 2
	for _, r := range h.rows {
		w = max(w, lipgloss.Width(r.label))
	}
	var out []string
	for i, r := range h.rows {
		label := r.label + strings.Repeat(" ", w-lipgloss.Width(r.label)+2)
		if i == h.at {
			out = append(out, focusSt.Render("› + "+label)+mutedSt.Render(r.hint))
			if st != nil {
				st.setHint(r.hint)
			}
			continue
		}
		out = append(out, bodySt.Render("  + "+label)+mutedSt.Render(r.hint))
	}
	return append(out, "")
}

// height is how many body rows the head takes.
func (h *hubHead) height() int {
	if len(h.rows) == 0 {
		return 0
	}
	return len(h.rows) + 1
}

// listCursor is the cursor the list renders: none while a create row
// has it.
func (h *hubHead) listCursor(c int) int {
	if h.on() {
		return -1
	}
	return c
}

// --- Integrations hub: Integrations / Grants tabs ---

// integrationsHub holds the integrations list and the grants list as
// two tabs of one screen. tab switches while either list is on screen.
type integrationsHub struct {
	integ  *integrationListView
	grants *grantListView
	tab    int // 0 integrations, 1 grants
}

func newIntegrationsHub(m *rootModel) *integrationsHub {
	h := &integrationsHub{integ: newIntegrationListView(m.adminClient, m.paths), grants: newGrantListView(m.adminClient, m.paths)}
	h.integ.width, h.integ.height = m.width, m.height
	h.integ.head = newHubHead(hubRow{"New integration", "a service and its first credential", (*rootModel).openAddIntegration})
	h.grants.head = newHubHead(hubRow{"New grant", "map a name to a credential", (*rootModel).openAddGrant})
	h.integ.hubTabs, h.grants.hubTabs = h.tabs, h.tabs
	return h
}

func (h *integrationsHub) tabs() []tab {
	return []tab{{"Services", len(h.integ.names), h.tab == 0}, {"Grants", len(h.grants.ids), h.tab == 1}}
}

func (h *integrationsHub) active() tea.Model {
	if h.tab == 1 {
		return h.grants
	}
	return h.integ
}

// integHubLoadedMsg carries both lists' loads.
type integHubLoadedMsg struct{ integ, grants tea.Msg }

// Init loads both lists so both tab counts show.
func (h *integrationsHub) Init() tea.Cmd { return h.load }

func (h *integrationsHub) load() tea.Msg {
	return integHubLoadedMsg{integ: h.integ.load(), grants: h.grants.load()}
}

func (h *integrationsHub) Done() bool {
	if h.tab == 1 {
		return h.grants.done
	}
	return h.integ.done
}

func (h *integrationsHub) Flash() string {
	if h.tab == 1 {
		return h.grants.flash
	}
	return h.integ.flash
}

func (h *integrationsHub) SetFlash(f string) {
	if h.tab == 1 {
		h.grants.flash = f
		return
	}
	h.integ.flash = f
}

func (h *integrationsHub) takeOpen() func(*rootModel) (tea.Model, tea.Cmd) {
	if h.tab == 1 {
		return h.grants.takeOpen()
	}
	return h.integ.takeOpen()
}

func (h *integrationsHub) Reload() tea.Cmd {
	return tea.Batch(h.integ.Reload(), h.grants.Reload())
}

// onList: the active tab shows its list (not a detail, form or help).
func (h *integrationsHub) onList() bool {
	if h.tab == 1 {
		return h.grants.loaded && h.grants.mode == grantModeList && !h.grants.help
	}
	return h.integ.loaded && h.integ.mode == integModeList && h.integ.sub == nil && !h.integ.help
}

func (h *integrationsHub) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch mm := msg.(type) {
	case tea.WindowSizeMsg:
		h.integ.Update(mm)
		h.grants.Update(mm)
		return h, nil
	case integHubLoadedMsg:
		_, c1 := h.integ.Update(mm.integ)
		_, c2 := h.grants.Update(mm.grants)
		return h, tea.Batch(c1, c2)
	case integListLoadedMsg:
		_, cmd := h.integ.Update(mm)
		return h, cmd
	case grantListLoadedMsg:
		if h.tab == 0 && h.integ.sub != nil {
			break // a grant opened from an integration's Grants tab reloads itself
		}
		_, cmd := h.grants.Update(mm)
		return h, cmd
	case tea.KeyMsg:
		if k := mm.String(); (k == "tab" || k == "shift+tab") && h.onList() {
			h.tab = 1 - h.tab
			h.integ.err, h.grants.err = "", ""
			return h, nil
		}
	}
	_, cmd := h.active().Update(msg)
	return h, cmd
}

func (h *integrationsHub) View() string { return h.active().View() }
