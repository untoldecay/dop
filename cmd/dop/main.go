// Command dop: the CLI lives in internal/dopcli so other builds (the
// phone's gomobile core) can import it; this file only starts it.
package main

import "github.com/fray/dop/internal/dopcli"

func main() { dopcli.Main() }
