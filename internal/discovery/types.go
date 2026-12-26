// Package discovery performs strictly passive, read-only local network
// observation. It never transmits probes, never captures packets, and never
// treats a discovered neighbor as authorized for assessment.
package discovery

import "time"

const (
	MaxNeighbors  = 4096
	MaxRoutes     = 2048
	MaxInterfaces = 256
	MaxSockets    = 4096
)

// Neighbor is a locally cached L2/L3 observation. Absence from a later table
// is not evidence that the device left the environment.
type Neighbor struct {
	Address   string
	MAC       string
	Interface string
	Family    string
	State     string
}

// Route is a local routing-table observation.
type Route struct {
	Destination string
	Gateway     string
	Interface   string
	Family      string
}

// Interface is a local adapter observation.
type Interface struct {
	Name      string
	Index     int
	MAC       string
	Addresses []string
	Flags     string
	VPN       bool
	Bridge    bool
}

// Socket is existing local connection metadata. It is not produced by probing.
type Socket struct {
	Protocol string
	Local    string
	Remote   string
	State    string
}

// Snapshot is one passive discovery collection.
type Snapshot struct {
	CollectedAt time.Time
	Interfaces  []Interface
	Neighbors   []Neighbor
	Routes      []Route
	Sockets     []Socket
	Limitations []string
	Truncated   bool
}
