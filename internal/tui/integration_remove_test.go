// dop-c6l.7 — removing credentials from the integration: ticks on the
// Credentials tab, the reseal / revoke preview before every removal.

package tui

import (
	"strings"
	"testing"
)

// integSub is the integration list's open sub-screen as a remove preview.
func integRemove(t *testing.T, r *hubRig, what string) *integrationRemoveView {
	t.Helper()
	h := childIs[*integrationsHub](t, r.m, what)
	rv, ok := h.integ.sub.(*integrationRemoveView)
	if !ok {
		t.Fatalf("%s: sub is %T, want the remove preview", what, h.integ.sub)
	}
	return rv
}

func TestIntegrationRemoveTicksAndPreview(t *testing.T) {
	r := newHubRig(t)
	r.hub("1")
	// acme…, github, linear, notion: open notion, Credentials tab.
	r.keys("down", "down", "down", "down", "enter", "tab")
	h := childIs[*integrationsHub](t, r.m, "notion detail")
	if h.integ.selectedName() != "notion" || h.integ.tab != 1 {
		t.Fatalf("on %q tab %d", h.integ.selectedName(), h.integ.tab)
	}
	r.keys(" ", " ")
	out := r.view()
	if strings.Count(out, "●") != 2 || !strings.Contains(out, "2 of 2 ticked") {
		t.Fatalf("both credentials should be ticked:\n%s", out)
	}
	r.keys("r")
	rv := integRemove(t, r, "r on ticked")
	if !rv.whole || len(rv.picked) != 2 {
		t.Fatalf("picked %v whole %v", rv.picked, rv.whole)
	}
	out = r.view()
	for _, want := range []string{"Remove integration notion?", "2 grants will be removed", "notion-read", "notion-write",
		"1 bearer will keep the removed env", "claude-code-laptop", "The integration is removed too", "enter remove"} {
		if !strings.Contains(out, want) {
			t.Errorf("preview missing %q:\n%s", want, out)
		}
	}
	// esc: back on the Credentials tab, ticks cleared by the reload.
	r.keys("esc")
	if h.integ.sub != nil || h.integ.mode != integModeDetail || h.integ.tab != 1 {
		t.Fatalf("esc: sub %T mode %d tab %d", h.integ.sub, h.integ.mode, h.integ.tab)
	}

	// No tick: r removes the credential under the cursor.
	r.load()
	r.keys("down", "r")
	rv = integRemove(t, r, "r on cursor")
	if rv.whole || len(rv.picked) != 1 || rv.picked[0] != "notion-write" {
		t.Fatalf("picked %v whole %v", rv.picked, rv.whole)
	}
	out = r.view()
	for _, want := range []string{"Remove 1 credential from notion?", "1 grant will be removed", "notion-write"} {
		if !strings.Contains(out, want) {
			t.Errorf("single preview missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "stale") || strings.Contains(out, "removed too") {
		t.Errorf("notion-write only feeds a revoked bearer:\n%s", out)
	}
	// A failure stays on the preview with the reason.
	r.m.Update(integrationRemoveResultMsg{err: "dop integration remove-token: boom"})
	if rv.step != irStepPreview || !strings.Contains(r.view(), "Remove failed") {
		t.Fatalf("failure: step %d\n%s", rv.step, r.view())
	}
	// Success: done screen, enter returns to the integration with a flash.
	r.m.Update(integrationRemoveResultMsg{})
	if !strings.Contains(r.view(), "✓ Credentials removed") {
		t.Fatalf("done:\n%s", r.view())
	}
	r.keys("enter")
	if h.integ.sub != nil || h.integ.mode != integModeDetail || !strings.Contains(h.integ.flash, "1 credential removed from notion") {
		t.Fatalf("after done: sub %T mode %d flash %q", h.integ.sub, h.integ.mode, h.integ.flash)
	}
}

func TestIntegrationRemoveFromRowAndAction(t *testing.T) {
	r := newHubRig(t)
	r.hub("1")
	// r on the github row: the whole integration, its bearer resealed.
	r.keys("down", "down", "r")
	rv := integRemove(t, r, "row r")
	out := r.view()
	if !rv.whole || rv.name != "github" {
		t.Fatalf("row r: %q whole %v", rv.name, rv.whole)
	}
	for _, want := range []string{"Remove integration github?", "1 grant will be removed",
		"1 bearer will be resealed", "codex-ci-runner", "1 bearer will keep the removed env", "claude-code-laptop"} {
		if !strings.Contains(out, want) {
			t.Errorf("row preview missing %q:\n%s", want, out)
		}
	}
	// Done on a whole removal returns to the list, not a gone detail.
	r.m.Update(integrationRemoveResultMsg{})
	r.keys("enter")
	h := childIs[*integrationsHub](t, r.m, "after whole remove")
	if h.integ.sub != nil || h.integ.mode != integModeList || h.integ.flash != "Removed github." {
		t.Fatalf("after whole remove: sub %T mode %d flash %q", h.integ.sub, h.integ.mode, h.integ.flash)
	}

	// linear: credential action Remove credential, then esc cancels.
	r.hub("1")
	r.keys("down", "down", "down", "enter", "tab", "enter")
	h = childIs[*integrationsHub](t, r.m, "linear actions")
	h.integ.tokenActionCursor = len(credActions) - 1
	r.keys("enter")
	rv = integRemove(t, r, "Remove credential action")
	if !strings.Contains(r.view(), "1 bearer will be resealed") || !rv.whole {
		t.Fatalf("linear's only credential: whole %v\n%s", rv.whole, r.view())
	}
	r.keys("esc")
	if h.integ.sub != nil || h.integ.mode != integModeDetail {
		t.Fatalf("esc: sub %T mode %d", h.integ.sub, h.integ.mode)
	}
}
