// Package trust holds what every Selfnet client ships with: the Selfnet
// root certificate, the default DNS nodes and the relay address.
// Rebuild clients after changing these files.
package trust

import (
	_ "embed"
	"strings"
)

var (
	//go:embed root.crt
	RootPEM []byte
	//go:embed nodes.txt
	nodes string
	//go:embed relay.txt
	relay string
	//go:embed namespaces.txt
	namespaces string
)

// Namespaces are the endings routed to Selfnet. All of them are covered by
// the root's name constraints; ones with no zone yet simply return NXDOMAIN,
// so turning one on later needs no client update.
func Namespaces() []string { return strings.Fields(namespaces) }

// Nodes is the default comma-separated Selfnet DNS node list.
func Nodes() string { return strings.Join(strings.Fields(nodes), ",") }

// Relay is the default relay URL (quic://host:port#name).
func Relay() string { return strings.TrimSpace(relay) }
