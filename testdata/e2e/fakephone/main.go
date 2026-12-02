// fakephone is the e2e stand-in for the relay and the iPhone app
// (internal/phone/phonetest). Build: go build -o X ./testdata/e2e/fakephone
//
//	fakephone relay --port-file F                     serve a fake relay on 127.0.0.1
//	fakephone pair --link L --state S [--name N]      pair as a new phone (prints the fingerprint)
//	fakephone answer --state S --decision D [--choice C] [--wait 60s]
//	                                                  answer the first open card in the inbox
//	fakephone inbox --state S                         print the open cards: "<n> items" then one request id per line
//	fakephone setup --state S [--wait 60s]            print the first admin-setup card's setup: "<vault_url> <pin> <ssh_url|->"
//	fakephone sign --state S --request-id R --decision D [--choice C] [--nonce N] [--at T] [--out F]
//	                                                  sign a decision without the relay
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/fray/dop/internal/phone"
	"github.com/fray/dop/internal/phone/phonetest"
)

type state struct {
	Relay         string `json:"relay"`
	Name          string `json:"name"`
	SigningPriv   string `json:"signing_priv"`
	AgreementPriv string `json:"agreement_priv"`
	DeviceToken   string `json:"device_token"`
	InboxToken    string `json:"inbox_token"`
	AdminPub      []byte `json:"admin_pub"` // trusted card signer, from a=
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "fakephone: "+f+"\n", a...)
	os.Exit(1)
}

func load(path string) (*phonetest.Phone, state) {
	b, err := os.ReadFile(path)
	if err != nil {
		die("%v", err)
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		die("%v", err)
	}
	p, err := phonetest.LoadPhone(s.Name, s.SigningPriv, s.AgreementPriv)
	if err != nil {
		die("%v", err)
	}
	p.DeviceToken, p.InboxToken = s.DeviceToken, s.InboxToken
	if len(s.AdminPub) > 0 {
		p.Trusted = [][]byte{s.AdminPub}
	}
	return p, s
}

func main() {
	if len(os.Args) < 2 {
		die("usage: fakephone relay|pair|answer|sign …")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	portFile := fs.String("port-file", "", "")
	link := fs.String("link", "", "")
	statePath := fs.String("state", "", "")
	name := fs.String("name", "Test iPhone", "")
	decision := fs.String("decision", "approve", "")
	choice := fs.String("choice", "", "")
	wait := fs.Duration("wait", 60*time.Second, "")
	reqID := fs.String("request-id", "", "")
	nonce := fs.String("nonce", "", "")
	at := fs.String("at", "", "")
	out := fs.String("out", "", "")
	_ = fs.Parse(os.Args[2:])

	switch os.Args[1] {
	case "relay":
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			die("%v", err)
		}
		url := "http://" + ln.Addr().String()
		if err := os.WriteFile(*portFile, []byte(url), 0o600); err != nil {
			die("%v", err)
		}
		die("%v", http.Serve(ln, phonetest.NewRelay()))

	case "pair":
		l, err := phonetest.ParseLink(*link)
		if err != nil {
			die("%v", err)
		}
		relay := l.Relay
		p := phonetest.NewPhone(*name)
		c := phonetest.Client{Base: relay}
		if err := c.Register(p); err != nil {
			die("register: %v", err)
		}
		sp, ap := p.Raw()
		b, _ := json.Marshal(state{Relay: relay, Name: *name, SigningPriv: sp, AgreementPriv: ap, DeviceToken: p.DeviceToken, InboxToken: p.InboxToken, AdminPub: l.AdminPub})
		if err := os.WriteFile(*statePath, b, 0o600); err != nil {
			die("%v", err)
		}
		fmt.Println("fingerprint", p.Fingerprint(), "device", p.DeviceID())
		st, err := c.Pair(p, *link, *wait)
		if err != nil {
			die("pair: %v", err)
		}
		fmt.Println("state", st)

	case "answer":
		p, s := load(*statePath)
		c := phonetest.Client{Base: s.Relay}
		deadline := time.Now().Add(*wait)
		for time.Now().Before(deadline) {
			items, cards, err := c.Inbox(p)
			if err != nil {
				die("inbox: %v", err)
			}
			if len(items) > 0 {
				ch := *choice
				if ch == "" && *decision == phone.Approve {
					ch = cards[0].Default
				}
				d := p.Decide(cards[0], *decision, ch, time.Now())
				if err := c.PostDecision(p, items[0].ItemID, d); err != nil {
					die("decide: %v", err)
				}
				fmt.Println("answered", cards[0].RequestID, cards[0].Kind, *decision, ch)
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		die("no card within %s", *wait)

	case "setup":
		p, s := load(*statePath)
		c := phonetest.Client{Base: s.Relay}
		deadline := time.Now().Add(*wait)
		for time.Now().Before(deadline) {
			_, cards, err := c.Inbox(p)
			if err != nil {
				die("inbox: %v", err)
			}
			for _, cd := range cards {
				if cd.Kind == phone.KindAdminSetup && cd.Setup != nil {
					ssh := cd.Setup.SSHURL
					if ssh == "" {
						ssh = "-"
					}
					fmt.Println(cd.Setup.VaultURL, cd.Setup.PIN, ssh)
					return
				}
			}
			time.Sleep(200 * time.Millisecond)
		}
		die("no admin-setup card within %s", *wait)

	case "inbox":
		p, s := load(*statePath)
		items, cards, err := phonetest.Client{Base: s.Relay}.Inbox(p)
		if err != nil {
			die("inbox: %v", err)
		}
		fmt.Println(len(items), "items")
		for _, c := range cards {
			fmt.Println(c.RequestID)
		}

	case "sign":
		p, _ := load(*statePath)
		when := time.Now()
		if *at != "" {
			t, err := phone.ParseTime(*at)
			if err != nil {
				die("%v", err)
			}
			when = t
		}
		n := *nonce
		if n == "" {
			n = phone.NewNonce()
		}
		d := p.Decide(phone.Card{RequestID: *reqID, Nonce: n}, *decision, *choice, when)
		b, _ := json.Marshal(d)
		if *out == "" {
			fmt.Println(string(b))
			return
		}
		if err := os.WriteFile(*out, b, 0o600); err != nil {
			die("%v", err)
		}
	default:
		die("unknown command %q", os.Args[1])
	}
}
