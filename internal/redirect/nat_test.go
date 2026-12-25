package redirect

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

// buildIPv4TCP assembles a minimal IPv4+TCP packet for NAT tests.
func buildIPv4TCP(src, dst net.IP, srcPort, dstPort uint16, flags byte) []byte {
	p := make([]byte, 20+20)
	p[0] = 0x45 // v4, hlen 5
	binary.BigEndian.PutUint16(p[2:], 40)
	p[8] = 64 // TTL
	p[9] = 6  // TCP
	copy(p[12:16], src.To4())
	copy(p[16:20], dst.To4())
	th := p[20:]
	binary.BigEndian.PutUint16(th[0:], srcPort)
	binary.BigEndian.PutUint16(th[2:], dstPort)
	th[13] = flags // SYN=0x02, ACK=0x10
	return p
}

// buildIPv6UDP assembles a minimal IPv6+UDP packet.
func buildIPv6UDP(src, dst net.IP, srcPort, dstPort uint16) []byte {
	p := make([]byte, 40+8)
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], 8)
	p[6] = 17 // UDP
	copy(p[8:24], src.To16())
	copy(p[24:40], dst.To16())
	uh := p[40:]
	binary.BigEndian.PutUint16(uh[0:], srcPort)
	binary.BigEndian.PutUint16(uh[2:], dstPort)
	binary.BigEndian.PutUint16(uh[4:], 8)
	return p
}

func TestParsePacketIPv4TCP(t *testing.T) {
	src := net.IPv4(192, 168, 1, 10)
	dst := net.IPv4(93, 184, 216, 34)
	p := buildIPv4TCP(src, dst, 51000, 443, 0x02)
	s, d, sp, dp, proto, ok := parsePacket(p)
	if !ok {
		t.Fatal("expected parse ok")
	}
	if !s.Equal(src) || !d.Equal(dst) {
		t.Fatalf("addrs: %v %v", s, d)
	}
	if sp != 51000 || dp != 443 || proto != protoTCP {
		t.Fatalf("tuple: %d %d %d", sp, dp, proto)
	}
}

func TestParsePacketIPv6UDP(t *testing.T) {
	src := net.ParseIP("2001:db8::1")
	dst := net.ParseIP("2001:db8::2")
	p := buildIPv6UDP(src, dst, 53000, 53)
	s, d, sp, dp, proto, ok := parsePacket(p)
	if !ok {
		t.Fatal("expected parse ok")
	}
	if !s.Equal(src) || !d.Equal(dst) {
		t.Fatalf("addrs: %v %v", s, d)
	}
	if sp != 53000 || dp != 53 || proto != protoUDP {
		t.Fatalf("tuple: %d %d %d", sp, dp, proto)
	}
}

func TestParsePacketRejectsFragment(t *testing.T) {
	src := net.IPv4(10, 0, 0, 1)
	dst := net.IPv4(10, 0, 0, 2)
	p := buildIPv4TCP(src, dst, 1, 2, 0x02)
	// non-zero fragment offset (bits 13..0 of the frag field)
	binary.BigEndian.PutUint16(p[6:], 0x0021)
	if _, _, _, _, _, ok := parsePacket(p); ok {
		t.Fatal("fragment must not be NATed")
	}
}

func TestParsePacketRejectsICMP(t *testing.T) {
	p := buildIPv4TCP(net.IPv4(1, 1, 1, 1), net.IPv4(2, 2, 2, 2), 0, 0, 0)
	p[9] = 1 // ICMP
	if _, _, _, _, _, ok := parsePacket(p); ok {
		t.Fatal("ICMP must not be NATed")
	}
}

func TestParsePacketShort(t *testing.T) {
	if _, _, _, _, _, ok := parsePacket([]byte{0x45, 0, 0}); ok {
		t.Fatal("short packet must be rejected")
	}
}

func TestMakeKeyStable(t *testing.T) {
	src4 := net.IPv4(192, 168, 1, 10)
	dst4 := net.IPv4(1, 1, 1, 1)
	k1 := makeKey(src4, dst4, 1234, 443, protoTCP)
	// 4-in-6 mapped form of the same IPv4 address must yield the same key.
	srcMapped := src4.To16()
	k2 := makeKey(srcMapped, dst4.To16(), 1234, 443, protoTCP)
	if k1 != k2 {
		t.Fatalf("v4 and mapped-v6 keys differ: %v vs %v", k1, k2)
	}
}

// fakeRelayPort stands in for relay.Relay in the pure NAT tests.
func TestNatForwardIPv4(t *testing.T) {
	src := net.IPv4(192, 168, 1, 10)
	dst := net.IPv4(93, 184, 216, 34)
	p := buildIPv4TCP(src, dst, 51000, 443, 0x02)
	e := &relayEntryShim{port: 41234}
	if err := natForwardShim(p, e); err != nil {
		t.Fatal(err)
	}
	if !net.IP(p[16:20]).Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("dst = %v, want 127.0.0.1", net.IP(p[16:20]))
	}
	if got := binary.BigEndian.Uint16(p[22:24]); got != 41234 {
		t.Fatalf("dst port = %d, want 41234", got)
	}
	// source must be untouched
	if !net.IP(p[12:16]).Equal(src) {
		t.Fatalf("src changed: %v", net.IP(p[12:16]))
	}
}

func TestNatReverseIPv4(t *testing.T) {
	relay := net.IPv4(127, 0, 0, 1)
	child := net.IPv4(192, 168, 1, 10)
	p := buildIPv4TCP(relay, child, 41234, 51000, 0x10)
	fwd := fwdInfo{origIP: net.IPv4(93, 184, 216, 34), origPort: 443}
	if err := natReverseShim(p, fwd); err != nil {
		t.Fatal(err)
	}
	if !net.IP(p[12:16]).Equal(fwd.origIP) {
		t.Fatalf("src = %v, want %v", net.IP(p[12:16]), fwd.origIP)
	}
	if got := binary.BigEndian.Uint16(p[20:22]); got != 443 {
		t.Fatalf("src port = %d, want 443", got)
	}
}

func TestNatForwardIPv6(t *testing.T) {
	src := net.ParseIP("2001:db8::1")
	dst := net.ParseIP("2001:db8::2")
	p := buildIPv6UDP(src, dst, 53000, 53)
	e := &relayEntryShim{port: 41235, v6: true}
	if err := natForwardShim(p, e); err != nil {
		t.Fatal(err)
	}
	if !net.IP(p[24:40]).Equal(net.ParseIP("::1")) {
		t.Fatalf("dst = %v, want ::1", net.IP(p[24:40]))
	}
	if got := binary.BigEndian.Uint16(p[42:44]); got != 41235 {
		t.Fatalf("dst port = %d, want 41235", got)
	}
}

func TestNatReverseIPv6(t *testing.T) {
	relay := net.ParseIP("::1")
	child := net.ParseIP("2001:db8::1")
	p := buildIPv6UDP(relay, child, 41235, 53000)
	fwd := fwdInfo{origIP: net.ParseIP("2001:db8::2"), origPort: 53}
	if err := natReverseShim(p, fwd); err != nil {
		t.Fatal(err)
	}
	if !net.IP(p[8:24]).Equal(fwd.origIP) {
		t.Fatalf("src = %v", net.IP(p[8:24]))
	}
	if got := binary.BigEndian.Uint16(p[40:42]); got != 53 {
		t.Fatalf("src port = %d, want 53", got)
	}
}

var _ = bytes.MinRead // keep bytes imported if shims move

func TestIsPlausibleFirstPacket(t *testing.T) {
	src := net.IPv4(192, 168, 1, 10)
	dst := net.IPv4(93, 184, 216, 34)
	syn := buildIPv4TCP(src, dst, 51000, 443, 0x02)
	if !isPlausibleFirstPacket(syn, protoTCP) {
		t.Fatal("SYN must be parkable")
	}
	ack := buildIPv4TCP(src, dst, 51000, 443, 0x10)
	if isPlausibleFirstPacket(ack, protoTCP) {
		t.Fatal("pure ACK of unknown flow must pass through immediately")
	}
	synack := buildIPv4TCP(src, dst, 51000, 443, 0x12)
	if isPlausibleFirstPacket(synack, protoTCP) {
		t.Fatal("SYN+ACK must not be parked")
	}
	udp := buildIPv6UDP(net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"), 53000, 53)
	if !isPlausibleFirstPacket(udp, protoUDP) {
		t.Fatal("UDP datagram must be parkable")
	}
}

func TestNatForwardReverseRoundTripIPv4(t *testing.T) {
	child := net.IPv4(192, 168, 1, 10)
	target := net.IPv4(203, 0, 113, 7)

	// ---- outbound path: child → target, NATed to the relay ----
	out := buildIPv4TCP(child, target, 51000, 8443, 0x02)
	e := &relayEntryShim{port: 40001}
	if err := natForwardShim(out, e); err != nil {
		t.Fatal(err)
	}
	if !net.IP(out[16:20]).Equal(net.IPv4(127, 0, 0, 1)) || binary.BigEndian.Uint16(out[22:24]) != 40001 {
		t.Fatalf("forward NAT wrong: dst=%v port=%d", net.IP(out[16:20]), binary.BigEndian.Uint16(out[22:24]))
	}
	// The child's source address and port survive the forward NAT.
	if !net.IP(out[12:16]).Equal(child) || binary.BigEndian.Uint16(out[20:22]) != 51000 {
		t.Fatal("forward NAT must keep the child's source endpoint")
	}

	// ---- return path: relay → child (as the stack sees it) ----
	// The relay replies from 127.0.0.1:40001 to the child's endpoint
	// (the source address of the NATed packet, i.e. the child's own IP).
	reply := buildIPv4TCP(net.IPv4(127, 0, 0, 1), child, 40001, 51000, 0x12)
	fwd := fwdInfo{origIP: target, origPort: 8443}
	if err := natReverseShim(reply, fwd); err != nil {
		t.Fatal(err)
	}
	// After reverse NAT the child believes it is talking to the target.
	if !net.IP(reply[12:16]).Equal(target) || binary.BigEndian.Uint16(reply[20:22]) != 8443 {
		t.Fatalf("reverse NAT wrong: src=%v port=%d", net.IP(reply[12:16]), binary.BigEndian.Uint16(reply[20:22]))
	}
	if !net.IP(reply[16:20]).Equal(child) || binary.BigEndian.Uint16(reply[22:24]) != 51000 {
		t.Fatal("reverse NAT must keep the child's destination endpoint")
	}
}
