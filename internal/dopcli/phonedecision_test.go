package dopcli

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fray/dop/internal/approvalcard"
	"github.com/fray/dop/internal/phone"
	"github.com/fray/dop/internal/phone/phonetest"
	"github.com/fray/dop/internal/vault"
)

// approve-remote's own check of --device-decision: it trusts the vault,
// never the watcher.
func TestVerifyDeviceDecision(t *testing.T) {
	p := phonetest.NewPhone("cam")
	v := &vault.Vault{Phones: map[string]vault.Phone{p.DeviceID(): {Name: "cam",
		SigningPub: base64.StdEncoding.EncodeToString(p.SigningPub()), AgreementPub: base64.StdEncoding.EncodeToString(p.AgreementPub())}}}
	requested := time.Now().Add(-time.Minute)
	expires := time.Now().Add(10 * time.Minute)
	dir := t.TempDir()
	write := func(d phone.Decision) string {
		b, _ := json.Marshal(d)
		f := filepath.Join(dir, "d.json")
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	lease := phone.Card{RequestID: "lease:aaaa1111", Nonce: phone.NewNonce()}
	claim := phone.Card{RequestID: "claim:0123abcd", Nonce: phone.NewNonce()}
	check := func(d phone.Decision, reqID string, opts []string) error {
		_, err := verifyDeviceDecision(v, write(d), reqID, opts, requested, expires)
		return err
	}
	if err := check(p.Decide(lease, phone.Approve, "30m", time.Now()), "lease:aaaa1111", approvalcard.LeaseDurations); err != nil {
		t.Fatalf("valid lease decision: %v", err)
	}
	if err := check(p.Decide(claim, phone.Approve, "", time.Now()), "claim:0123abcd", nil); err != nil {
		t.Fatalf("valid claim decision: %v", err)
	}
	bad := map[string]error{
		"other request":  check(p.Decide(lease, phone.Approve, "30m", time.Now()), "lease:bbbb2222", approvalcard.LeaseDurations),
		"lease vs claim": check(p.Decide(lease, phone.Approve, "30m", time.Now()), "claim:0123abcd", nil),
		"choice":         check(p.Decide(lease, phone.Approve, "4h", time.Now()), "lease:aaaa1111", approvalcard.LeaseDurations),
		"deny":           check(p.Decide(lease, phone.Deny, "", time.Now()), "lease:aaaa1111", approvalcard.LeaseDurations),
		"too late":       check(p.Decide(lease, phone.Approve, "10m", expires.Add(5*time.Minute)), "lease:aaaa1111", approvalcard.LeaseDurations),
		"unpaired":       check(phonetest.NewPhone("x").Decide(lease, phone.Approve, "10m", time.Now()), "lease:aaaa1111", approvalcard.LeaseDurations),
	}
	tampered := p.Decide(lease, phone.Approve, "10m", time.Now())
	tampered.Choice = "1h"
	bad["tampered"] = check(tampered, "lease:aaaa1111", approvalcard.LeaseDurations)
	for name, err := range bad {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := verifyDeviceDecision(v, filepath.Join(dir, "missing.json"), "x", nil, requested, expires); err == nil || !strings.Contains(err.Error(), "device decision") {
		t.Errorf("missing file: %v", err)
	}
}

func TestPhoneCardForClaim(t *testing.T) {
	q := pendingQuestion{id: "claim:abc", card: approvalcard.Card{Kind: approvalcard.KindRemoteClaim, Subject: "s", Who: "agent key p256", Where: "vps"}}
	now := time.Date(2026, 11, 29, 14, 3, 0, 0, time.UTC)
	c := phoneCardFor(q, "bm9uY2U=", now, "mac")
	b, _ := c.Marshal()
	if c.Title != "Remote agent claim" || c.Kind != "remote-claim" || c.Default != "" || !strings.Contains(string(b), `"options":[]`) ||
		c.ExpiresAt != "2026-11-29T14:18:00Z" || c.IssuedAt != "2026-11-29T14:03:00Z" || c.Risk != "routine" {
		t.Fatalf("card %+v", c)
	}
}
