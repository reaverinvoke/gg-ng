// Package mapper tracks which local listener port corresponds to which
// original destination.
//
// Design (clean room): every intercepted connect() gets its own dedicated
// loopback listener with a unique ephemeral port. The port identifies the
// original target unambiguously, so the relay never has to guess from peer
// addresses, and no kernel tricks (TPROXY, IP_TRANSPARENT) are needed.
package mapper

import (
	"sync"
)

// Target is an intercepted destination: a host (IP literal or name) and port.
type Target struct {
	Host string
	Port uint16
}

// Mapper stores port -> target associations.
type Mapper struct {
	mu     sync.RWMutex
	byPort map[uint16]Target
}

// New returns an empty Mapper.
func New() *Mapper {
	return &Mapper{byPort: map[uint16]Target{}}
}

// Put associates port with target.
func (m *Mapper) Put(port uint16, t Target) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.byPort[port] = t
}

// Get returns the target for port.
func (m *Mapper) Get(port uint16) (Target, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.byPort[port]
	return t, ok
}

// Delete removes the association for port.
func (m *Mapper) Delete(port uint16) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.byPort, port)
}

// Len returns the number of live associations.
func (m *Mapper) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.byPort)
}
