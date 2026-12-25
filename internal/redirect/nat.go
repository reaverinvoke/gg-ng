// Packet NAT for the WinDivert NETWORK layer (portable, pure Go):
// rewrite the destination of outbound packets to the local relay and the
// source of inbound packets back to the original target, IPv4 and IPv6,
// TCP and UDP.
//
// Checksums are recalculated by WinDivertHelperCalcChecksums after the
// rewrite (Windows only), so this file only moves bytes. The parsing
// logic is pure and unit-tested on every platform via nat_test.go.
package redirect

import (
	"encoding/binary"
	"errors"
	"net"
)

// Errors surfaced by the NAT.
var (
	errNoIPv4   = errors.New("nat: not an IPv4 packet")
	errNoIPv6   = errors.New("nat: not an IPv6 packet")
	errShortHdr = errors.New("nat: packet too short")
)

// ipHdrLen returns the IP header length and L4 protocol for an IPv4 packet.
func ip4HdrLen(b []byte) (int, uint8, error) {
	if len(b) < 20 {
		return 0, 0, errShortHdr
	}
	if b[0]>>4 != 4 {
		return 0, 0, errNoIPv4
	}
	hlen := int(b[0]&0x0f) * 4
	if hlen < 20 || len(b) < hlen {
		return 0, 0, errShortHdr
	}
	return hlen, b[9], nil
}

// ip6Proto returns the L4 protocol of an IPv6 packet (no extension header
// walk: Windows TCP/UDP traffic does not chain ext headers before L4 in
// practice, and WinDivert delivers reassembled packets).
func ip6Proto(b []byte) (uint8, error) {
	if len(b) < 40 {
		return 0, errShortHdr
	}
	if b[0]>>4 != 6 {
		return 0, errNoIPv6
	}
	return b[6], nil
}

// protoTCP / protoUDP are the IPPROTO numbers used in the IP header.
const (
	protoTCP uint8 = 6
	protoUDP uint8 = 17
)

// l4Ports reads (srcPort, dstPort) from the L4 header at off.
func l4Ports(b []byte, off int) (uint16, uint16, error) {
	if len(b) < off+4 {
		return 0, 0, errShortHdr
	}
	return binary.BigEndian.Uint16(b[off:]), binary.BigEndian.Uint16(b[off+2:]), nil
}

// setL4Ports rewrites both ports in place.
func setL4Ports(b []byte, off int, src, dst uint16) {
	binary.BigEndian.PutUint16(b[off:], src)
	binary.BigEndian.PutUint16(b[off+2:], dst)
}

// natKey identifies one direction of a translated flow. The ports are the
// ORIGINAL ports as seen by the child (pre-NAT): outbound dst and inbound
// src. addr is the ORIGINAL destination address (pre-NAT).
type natKey struct {
	srcIP   [16]byte
	dstIP   [16]byte
	srcPort uint16
	dstPort uint16
	proto   uint8
}

// makeKey builds the key from a packet's 5-tuple.
func makeKey(srcIP, dstIP net.IP, srcPort, dstPort uint16, proto uint8) natKey {
	k := natKey{srcPort: srcPort, dstPort: dstPort, proto: proto}
	copy(k.srcIP[:], srcIP.To16())
	copy(k.dstIP[:], dstIP.To16())
	return k
}

// parsePacket extracts the 5-tuple of an IP packet.
// Returns nil IPs on unsupported packets (not IP, fragmented, too short).
func parsePacket(b []byte) (srcIP, dstIP net.IP, srcPort, dstPort uint16, proto uint8, ok bool) {
	if len(b) < 20 {
		return nil, nil, 0, 0, 0, false
	}
	switch b[0] >> 4 {
	case 4:
		hlen, p, err := ip4HdrLen(b)
		if err != nil || hlen > len(b) {
			return nil, nil, 0, 0, 0, false
		}
		// Skip fragments (non-zero frag offset); MF-only first fragments
		// of TCP/UDP are rare enough to pass through untouched.
		frag := binary.BigEndian.Uint16(b[6:8])
		if frag&0x1fff != 0 {
			return nil, nil, 0, 0, 0, false
		}
		srcIP = net.IP(b[12:16]).To4()
		dstIP = net.IP(b[16:20]).To4()
		if p != protoTCP && p != protoUDP {
			return nil, nil, 0, 0, 0, false
		}
		sp, dp, err := l4Ports(b, hlen)
		if err != nil {
			return nil, nil, 0, 0, 0, false
		}
		return srcIP, dstIP, sp, dp, p, true
	case 6:
		p, err := ip6Proto(b)
		if err != nil || (p != protoTCP && p != protoUDP) {
			return nil, nil, 0, 0, 0, false
		}
		srcIP = net.IP(b[8:24])
		dstIP = net.IP(b[24:40])
		sp, dp, err := l4Ports(b, 40)
		if err != nil {
			return nil, nil, 0, 0, 0, false
		}
		return srcIP, dstIP, sp, dp, p, true
	}
	return nil, nil, 0, 0, 0, false
}

// setDstIPv4 rewrites the IPv4 destination in place.
func setDstIPv4(b []byte, ip net.IP) {
	copy(b[16:20], ip.To4())
}

// setSrcIPv4 rewrites the IPv4 source in place.
func setSrcIPv4(b []byte, ip net.IP) {
	copy(b[12:16], ip.To4())
}

// setDstIPv6 rewrites the IPv6 destination in place.
func setDstIPv6(b []byte, ip net.IP) {
	copy(b[24:40], ip.To16())
}

// setSrcIPv6 rewrites the IPv6 source in place.
func setSrcIPv6(b []byte, ip net.IP) {
	copy(b[8:24], ip.To16())
}

// fwdInfo remembers one redirected connection's original peer, for the
// reverse NAT of relay → child loopback packets (used by the Windows
// backend and the portable NAT tests).
type fwdInfo struct {
	origIP   net.IP
	origPort uint16
}

// ---- test shims (portable) --------------------------------------------
// The Windows backend couples NAT with relay.Relay; these shims let the
// pure rewrite logic be unit-tested on any OS without pulling in the
// windows-only types.

// relayEntryShim is the testable projection of the Windows relayEntry.
type relayEntryShim struct {
	port uint16 // relay's local port
	v6   bool
}

// fwdInfoShim mirrors fwdInfo (kept as the same type on Windows).

// natForwardShim rewrites dst to 127.0.0.1/::1:port, preserving family.
func natForwardShim(p []byte, e *relayEntryShim) error {
	switch p[0] >> 4 {
	case 4:
		hlen, _, err := ip4HdrLen(p)
		if err != nil {
			return err
		}
		if len(p) < hlen+4 {
			return errShortHdr
		}
		setDstIPv4(p, net.IPv4(127, 0, 0, 1))
		binary.BigEndian.PutUint16(p[hlen+2:], e.port)
		return nil
	case 6:
		if len(p) < 44 {
			return errShortHdr
		}
		setDstIPv6(p, net.ParseIP("::1"))
		binary.BigEndian.PutUint16(p[42:], e.port)
		return nil
	}
	return errShortHdr
}

// natReverseShim rewrites src back to the original target.
func natReverseShim(p []byte, fwd fwdInfo) error {
	switch p[0] >> 4 {
	case 4:
		hlen, _, err := ip4HdrLen(p)
		if err != nil {
			return err
		}
		if len(p) < hlen+4 {
			return errShortHdr
		}
		setSrcIPv4(p, fwd.origIP)
		binary.BigEndian.PutUint16(p[hlen:], fwd.origPort)
		return nil
	case 6:
		if len(p) < 44 {
			return errShortHdr
		}
		setSrcIPv6(p, fwd.origIP)
		binary.BigEndian.PutUint16(p[40:], fwd.origPort)
		return nil
	}
	return errShortHdr
}

// isPlausibleFirstPacket reports whether the packet could be the first of
// a not-yet-tracked flow worth parking briefly: a TCP SYN (no ACK) or a
// UDP datagram. Data packets of unknown flows are passed through
// immediately (they belong to other processes' long-lived flows).
func isPlausibleFirstPacket(p []byte, _ uint8) bool {
	switch p[0] >> 4 {
	case 4:
		hlen, pr, err := ip4HdrLen(p)
		if err != nil {
			return false
		}
		switch pr {
		case protoTCP:
			return len(p) >= hlen+14 && p[hlen+13] == 0x02 // SYN only
		case protoUDP:
			return len(p) >= hlen+8
		}
		return false
	case 6:
		switch p[6] {
		case protoTCP:
			return len(p) >= 40+14 && p[40+13] == 0x02
		case protoUDP:
			return len(p) >= 40+8
		}
		return false
	}
	return false
}
