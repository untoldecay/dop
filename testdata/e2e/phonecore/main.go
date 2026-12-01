// phonecore drives mobile/dopcore the way the app does, from a shell, so
// the e2e can play the phone-as-admin (dpi-dds) without a phone.
//
//	phonecore -home H -sock S join URL PIN PASS APPROVAL
//	phonecore -home H -sock S token HOST TOKEN
//	phonecore -home H -sock S pull | pending | isadmin
//	phonecore -home H -sock S approve PASS ID DECISION_FILE   (unlock, answer, lock: one process)
//	phonecore -home H -sock S approve-locked ID DECISION_FILE (no unlock: must fail)
//	phonecore -home H -sock S reject ID
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/fray/dop/mobile/dopcore"
)

type lines struct{}

// realOut is the process stdout before dopcore swaps it for a pipe.
var realOut = os.Stdout

func (lines) Line(s string) { fmt.Fprintln(realOut, s) }

func die(f string, a ...any) { fmt.Fprintf(os.Stderr, "phonecore: "+f+"\n", a...); os.Exit(1) }

func main() {
	home := flag.String("home", "", "")
	sock := flag.String("sock", "", "")
	flag.Parse()
	a := flag.Args()
	if len(a) == 0 {
		die("no command")
	}
	if err := dopcore.Setup(*home, *sock); err != nil {
		die("%v", err)
	}
	need := func(n int) {
		if len(a) != n+1 {
			die("%s: %d args", a[0], n)
		}
	}
	switch a[0] {
	case "join":
		need(4)
		_, err := dopcore.Join(a[1], a[2], a[3], a[4], "3m", lines{})
		if err != nil {
			die("join: %v", err)
		}
	case "token":
		need(2)
		if err := dopcore.SaveRepoToken(a[1], a[2]); err != nil {
			die("%v", err)
		}
	case "pull":
		if err := dopcore.Pull(); err != nil {
			die("pull: %v", err)
		}
	case "pending":
		j, err := dopcore.PendingJSON()
		if err != nil {
			die("%v", err)
		}
		fmt.Println(j)
	case "isadmin":
		fmt.Println(dopcore.IsAdmin())
	case "approve", "approve-locked":
		var id, file string
		if a[0] == "approve" {
			need(3)
			if err := dopcore.Unlock(a[1]); err != nil {
				die("unlock: %v", err)
			}
			defer dopcore.Lock()
			id, file = a[2], a[3]
		} else {
			need(2)
			id, file = a[1], a[2]
		}
		d, err := os.ReadFile(file)
		if err != nil {
			die("%v", err)
		}
		out, err := dopcore.Approve(id, string(d))
		fmt.Print(out)
		if err != nil {
			dopcore.Lock()
			die("approve: %v", err)
		}
	case "reject":
		need(1)
		out, err := dopcore.Reject(a[1])
		fmt.Print(out)
		if err != nil {
			die("reject: %v", err)
		}
	default:
		die("unknown command %q", a[0])
	}
}
