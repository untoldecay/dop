package admin

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// callWith sends one request with an explicit ticket.
func callWith(c *Client, op string, data any, ticket string) error {
	var raw json.RawMessage
	if data != nil {
		raw, _ = json.Marshal(data)
	}
	_, err := c.call(Request{Op: op, Data: raw, Ticket: ticket})
	return err
}

func TestHostModeRefusesWithoutTicket(t *testing.T) {
	k, _ := Generate()
	sock := shortSock(t)
	s, err := StartSession(SessionOpts{Keys: k, SockPath: sock, HostMode: true, IdleTTL: NoExpiry, AbsTTL: NoExpiry})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown()
	SetProcessTicket("")
	c := NewClient(sock)
	st, err := c.Status()
	if err != nil || !st.Unlocked || !st.HostMode {
		t.Fatalf("status %+v %v", st, err)
	}
	if err := c.KeepAlive(); err != nil {
		t.Fatalf("keep_alive refused: %v", err)
	}
	sign := SignReq{DataHex: "00"}
	for _, op := range []string{OpSign, OpDecryptVault, OpEncryptVault} {
		if err := callWith(c, op, sign, ""); err == nil || !strings.Contains(err.Error(), ErrHostOnly) {
			t.Fatalf("%s without ticket: %v", op, err)
		}
		if err := callWith(c, op, sign, "deadbeef"); err == nil || !strings.Contains(err.Error(), ErrHostOnly) {
			t.Fatalf("%s with a made-up ticket: %v", op, err)
		}
	}
	// Never served on a host session, whatever the ticket.
	for _, op := range []string{OpUnwrapPortable, OpApprovalPopup, OpApprovalPhones, OpShellTrust, OpTrustContext, OpSetTTL, OpLogout} {
		if err := callWith(c, op, map[string]string{}, s.HostTicket()); err == nil || !strings.Contains(err.Error(), ErrHostOnly) {
			t.Fatalf("%s with the process ticket: %v", op, err)
		}
	}
	// Logout was refused: still up.
	if !c.SessionActive() {
		t.Fatal("session ended")
	}
}

func TestHostModeTickets(t *testing.T) {
	k, _ := Generate()
	sock := shortSock(t)
	now := time.Now()
	clock := func() time.Time { return now }
	s, err := StartSession(SessionOpts{Keys: k, SockPath: sock, HostMode: true, IdleTTL: NoExpiry, AbsTTL: NoExpiry, NowFn: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown()
	defer SetProcessTicket("")
	c := NewClient(sock)
	// Process ticket: the run process' own watcher.
	SetProcessTicket(s.HostTicket())
	if _, err := c.Sign([]byte("x")); err != nil {
		t.Fatalf("process ticket refused: %v", err)
	}
	SetProcessTicket("")
	// One-shot: works until revoked, and until it expires.
	tk := s.IssueTicket(time.Minute)
	if err := callWith(c, OpSign, SignReq{DataHex: "00"}, tk); err != nil {
		t.Fatalf("one-shot refused: %v", err)
	}
	s.RevokeTicket(tk)
	if err := callWith(c, OpSign, SignReq{DataHex: "00"}, tk); err == nil {
		t.Fatal("revoked ticket accepted")
	}
	tk = s.IssueTicket(time.Minute)
	now = now.Add(2 * time.Minute)
	if err := callWith(c, OpSign, SignReq{DataHex: "00"}, tk); err == nil {
		t.Fatal("expired ticket accepted")
	}
}

func TestNormalSessionIgnoresTickets(t *testing.T) {
	k, _ := Generate()
	sock := shortSock(t)
	s, err := StartSession(SessionOpts{Keys: k, SockPath: sock})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown()
	c := NewClient(sock)
	if st, _ := c.Status(); st == nil || st.HostMode || s.HostTicket() != "" {
		t.Fatalf("normal session reports host mode: %+v", st)
	}
	if _, err := c.Sign([]byte("x")); err != nil {
		t.Fatal(err)
	}
}
