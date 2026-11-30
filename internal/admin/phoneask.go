package admin

import (
	"context"
	"encoding/json"
	"time"

	"github.com/fray/dop/internal/approvalcard"
	"github.com/fray/dop/internal/approvalprompt"
)

// Local approvals on paired phones (dop-1rj). While the daemon's dialog
// asks the operator, the same question goes to every phone this admin
// paired; the first answer wins. The forwarding itself (vault, relay,
// signatures) lives in cmd/dop; the daemon only races the two.

// PhoneQuestion is one local question for the phones.
type PhoneQuestion struct {
	Card approvalcard.Card // Expires is set: the phone's card dies with the dialog
}

// PhoneAnswer is a verified phone decision: the signature checked
// against the paired key, the request id, the nonce, the choice and
// the time window all matched what was forwarded.
type PhoneAnswer struct {
	Approved bool
	Choice   string
	DeviceID string
	Method   string // what the phone says unlocked the key ("biometry", …)
}

// PhoneAsker forwards q to the paired phones and blocks until one of
// them answers (ok = true) or ctx ends or the card expires (ok =
// false). It returns ok = false at once when nothing was forwarded (no
// phone paired, DOP_NO_PHONE=1). Before returning it takes its cards
// back from the relay, so a question answered at the dialog vanishes
// from the phone.
type PhoneAsker func(ctx context.Context, q PhoneQuestion) (PhoneAnswer, bool)

// PhoneForwarder is what the daemon needs to put local questions on
// the paired phones.
type PhoneForwarder struct {
	Ask PhoneAsker
	// Wait is how long a question stays open for the phones (from the
	// moment it is asked) when that is longer than the dialog: a phone
	// in a pocket needs minutes, not the dialog's 15-60 s. nil / 0 =
	// as long as the dialog. Ask returns at once when no phone is
	// paired, so then the timing is the dialog's.
	Wait func() time.Duration
	// Paired says whether a question would reach a phone now (for the
	// "waiting … (up to 5m)" line the asking CLI prints).
	Paired func() bool
}

// SetPhones turns forwarding of local questions on (zero value = off).
func (s *Session) SetPhones(f PhoneForwarder) {
	s.mu.Lock()
	s.phones = f
	s.mu.Unlock()
}

// phoneWait is how long an eligible question stays open for the phones.
func (s *Session) phoneWait(dialog time.Duration) time.Duration {
	s.mu.Lock()
	w := s.phones.Wait
	s.mu.Unlock()
	if w != nil {
		if d := w(); d > dialog {
			return d
		}
	}
	return dialog
}

// opApprovalPhones answers the CLI's "would this question also reach a
// phone, and for how long?" before it asks (dop-1rj).
func (s *Session) opApprovalPhones(payload []byte) Response {
	var req ApprovalPhonesReq
	if err := json.Unmarshal(payload, &req); err != nil {
		return Response{Error: "approval_phones: bad payload"}
	}
	s.mu.Lock()
	f := s.phones
	s.mu.Unlock()
	out := ApprovalPhonesResp{}
	if f.Ask != nil && PhoneEligible(req.Kind) && (f.Paired == nil || f.Paired()) {
		dialog := time.Duration(req.TimeoutMs) * time.Millisecond
		if dialog <= 0 {
			dialog = 60 * time.Second
		}
		out.WaitMs = s.phoneWait(dialog).Milliseconds()
	}
	body, _ := json.Marshal(out)
	return okResp(body)
}

// PhoneEligible says which local questions may be answered on a phone.
// The phone's signature replaces the approval passphrase only where
// the remote path already takes a signed phone decision for the same
// thing:
//
//   - claim (an agent binds a PIN bearer on this Mac) ≈ remote-claim;
//   - print_use (`dop use` hands a local agent its bearer and opens the
//     trust context) ≈ lease (a server's agent gets a bearer with the
//     same grants).
//
// print_env (upstream keys into a transcript), print_issue (a freshly
// minted bearer + PIN) and print_claim stay at the dialog with the
// typed passphrase: nothing remote hands those out on a phone tap.
func PhoneEligible(kind string) bool {
	switch kind {
	case string(approvalcard.KindClaim), "print_use":
		return true
	}
	return false
}

type windowOutcome struct {
	res approvalprompt.Result
	err error
}

type phoneOutcome struct {
	ans PhoneAnswer
	ok  bool
}

// askBoth puts the question up at the dialog and, when eligible, on
// the phones. The first answer wins and the other side is called off
// (ctx). phone is nil when the result came from the dialog. A dialog
// that cannot open (no GUI, DOP_NO_POPUP=1) leaves the phones alone to
// answer until the card expires; with nothing from them the dialog's
// error is returned (the caller falls back as before).
func (s *Session) askBoth(q approvalprompt.Question, phoneCard *approvalcard.Card, noWindow bool) (approvalprompt.Result, *PhoneAnswer, error) {
	s.mu.Lock()
	ask, prompt := s.phones.Ask, s.prompt
	s.mu.Unlock()
	if prompt == nil {
		prompt = approvalprompt.AskCard
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	winCh := make(chan windowOutcome, 1)
	if noWindow {
		winCh <- windowOutcome{err: approvalprompt.ErrUnsupported}
	} else {
		go func() {
			res, err := prompt(ctx, q)
			winCh <- windowOutcome{res, err}
		}()
	}
	var phoneCh chan phoneOutcome
	if ask != nil && phoneCard != nil {
		phoneCh = make(chan phoneOutcome, 1)
		timeout := q.Timeout
		if timeout <= 0 {
			timeout = 60 * time.Second
		}
		pc := *phoneCard
		if exp := s.now().Add(s.phoneWait(timeout)); pc.Expires.IsZero() || pc.Expires.After(exp) {
			pc.Expires = exp
		}
		pctx, pcancel := context.WithDeadline(ctx, pc.Expires)
		go func() {
			defer pcancel()
			a, ok := ask(pctx, PhoneQuestion{Card: pc})
			phoneCh <- phoneOutcome{a, ok}
		}()
	}

	var win windowOutcome
	winDone := false
	for {
		select {
		case w := <-winCh:
			winCh, winDone, win = nil, true, w
			// No dialog here, or it gave up unanswered: the phones keep
			// the question until their window ends.
			if phoneCh != nil && (w.err != nil || w.res.Timeout) {
				continue
			}
			return w.res, nil, w.err // cancel() takes the phone cards back
		case p := <-phoneCh:
			phoneCh = nil
			if p.ok {
				return approvalprompt.Result{}, &p.ans, nil // cancel() closes the dialog
			}
			if winDone {
				return win.res, nil, win.err // what the dialog's timeout / error did before
			}
		}
	}
}
