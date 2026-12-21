// selfnet-host is the site owner's tool; see package hostcmd.
// The "selfnet" command (installed with the resolver) includes it too.
package main

import (
	"os"

	"selfnet/internal/hostcmd"
)

func main() { hostcmd.Main("selfnet-host", os.Args[1:]) }
