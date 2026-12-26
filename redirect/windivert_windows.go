//go:build windows

// Package redirect: WinDivert binding (clean-room transcription of the
// WinDivert 2.2.2 user-mode API from include/windivert.h, LGPL).
//
// WinDivert.dll / WinDivert(32|64).sys are loaded at runtime with
// windows.NewLazySystemDLL, so the binary has no link-time dependency and
// ships the DLL+SYS next to the .exe (see internal/redirect/README).
package redirect

import (
	"encoding/binary"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WINDIVERT_LAYER values (windivert.h).
const (
	wdLayerNetwork = 0
	wdLayerFlow    = 2
	wdLayerSocket  = 3
	wdLayerReflect = 4
)

// WINDIVERT_EVENT values.
const (
	wdEventFlowEstablished = 1
	wdEventFlowDeleted     = 2
)

// WinDivertOpen flags.
const (
	wdFlagSniff    = 0x0001
	wdFlagRecvOnly = 0x0004
)

// WinDivertHelperCalcChecksums flags (0 = recalc everything).
const wdCalcChecksumsAll = 0

// Address layout (WINDIVERT_ADDRESS, 64-byte payload union):
//
//	INT64  Timestamp
//	UINT32 bitfields: Layer:8 Event:8 Sniffed:1 Outbound:1 Loopback:1
//	                  Impostor:1 IPv6:1 IPChecksum:1 TCPChecksum:1
//	                  UDPChecksum:1 Reserved1:8
//	UINT32 Reserved2
//	UINT8  Reserved3[64]   (union: Network/Flow/Socket/Reflect data)
const (
	wdAddrHdrSize  = 8 + 4 + 4 // Timestamp + bitfields + Reserved2
	wdAddrFlowOff  = wdAddrHdrSize
	wdAddrTotalLen = wdAddrHdrSize + 64
)

// Bit positions inside the bitfield word (little-endian, LSB-first).
const (
	wdBitLayer       = 0
	wdBitEvent       = 8
	wdBitSniffed     = 16
	wdBitOutbound    = 17
	wdBitLoopback    = 18
	wdBitImpostor    = 19
	wdBitIPv6        = 20
	wdBitIPChecksum  = 21
	wdBitTCPChecksum = 22
	wdBitUDPChecksum = 23
)

// wdAddr is the Go view of a received WINDIVERT_ADDRESS.
type wdAddr struct {
	Raw       [wdAddrTotalLen]byte
	Flow      wdFlowData
	Outbound  bool
	Loopback  bool
	IPv6      bool
	Impostor  bool
	Event     uint8
	Timestamp int64
}

// wdFlowData mirrors WINDIVERT_DATA_FLOW (and SOCKET, same layout).
type wdFlowData struct {
	EndpointID       uint64
	ParentEndpointID uint64
	ProcessID        uint32
	LocalAddr        [4]uint32 // host byte order per 32-bit word
	RemoteAddr       [4]uint32
	LocalPort        uint16 // host byte order
	RemotePort       uint16
	Protocol         uint8
}

// decodeAddr parses the raw WINDIVERT_ADDRESS buffer.
func decodeAddr(raw []byte) (a wdAddr) {
	copy(a.Raw[:], raw)
	bits := binary.LittleEndian.Uint32(raw[8:12])
	a.Timestamp = int64(binary.LittleEndian.Uint64(raw[0:8]))
	a.Event = uint8(bits >> wdBitEvent)
	a.Outbound = bits&(1<<wdBitOutbound) != 0
	a.Loopback = bits&(1<<wdBitLoopback) != 0
	a.Impostor = bits&(1<<wdBitImpostor) != 0
	a.IPv6 = bits&(1<<wdBitIPv6) != 0
	f := raw[wdAddrFlowOff:]
	a.Flow.EndpointID = binary.LittleEndian.Uint64(f[0:8])
	a.Flow.ParentEndpointID = binary.LittleEndian.Uint64(f[8:16])
	a.Flow.ProcessID = binary.LittleEndian.Uint32(f[16:20])
	for i := 0; i < 4; i++ {
		a.Flow.LocalAddr[i] = binary.LittleEndian.Uint32(f[20+4*i : 24+4*i])
		a.Flow.RemoteAddr[i] = binary.LittleEndian.Uint32(f[36+4*i : 40+4*i])
	}
	a.Flow.LocalPort = binary.LittleEndian.Uint16(f[52:54])
	a.Flow.RemotePort = binary.LittleEndian.Uint16(f[54:56])
	a.Flow.Protocol = f[56]
	return a
}

// LocalIP returns the flow's local address as a net.IP (host order words).
func (f wdFlowData) LocalIP() net.IP {
	return wdWordsToIP(f.LocalAddr, false)
}

// RemoteIP returns the flow's remote address as a net.IP.
func (f wdFlowData) RemoteIP() net.IP {
	return wdWordsToIP(f.RemoteAddr, false)
}

// wdWordsToIP converts the WinDivert host-byte-order 32-bit words into a
// net.IP. WinDivert stores addresses in host byte order: for IPv4, word[0]
// host order == big-endian bytes of the address when read as
// binary.BigEndian on a little-endian machine... in fact host order of the
// network-order-loaded word, so the bytes in memory BE are the address.
// For IPv6, each of the 4 words holds 4 address bytes in host order.
func wdWordsToIP(words [4]uint32, ipv6 bool) net.IP {
	if !ipv6 {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, words[0])
		return ip
	}
	ip := make(net.IP, 16)
	for i := 0; i < 4; i++ {
		binary.BigEndian.PutUint32(ip[4*i:4*i+4], words[i])
	}
	return ip
}

var (
	modWinDivert               = windows.NewLazySystemDLL("WinDivert.dll")
	procWinDivertOpen          = modWinDivert.NewProc("WinDivertOpen")
	procWinDivertRecv          = modWinDivert.NewProc("WinDivertRecv")
	procWinDivertSend          = modWinDivert.NewProc("WinDivertSend")
	procWinDivertShutdown      = modWinDivert.NewProc("WinDivertShutdown")
	procWinDivertClose         = modWinDivert.NewProc("WinDivertClose")
	procWinDivertSetParam      = modWinDivert.NewProc("WinDivertSetParam")
	procWinDivertCalcChecksums = modWinDivert.NewProc("WinDivertHelperCalcChecksums")
)

// WINDIVERT_PARAM_QUEUE_TIME = 1 (see windivert.h).
const wdParamQueueTime = 1

// wdHandle wraps a WinDivert handle.
type wdHandle struct {
	h windows.Handle
}

// wdOpen opens a WinDivert handle. filter is the WinDivert filter language
// string, layer one of the wdLayer* constants.
func wdOpen(filter string, layer int, priority int16, flags uint64) (*wdHandle, error) {
	cf, err := windows.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}
	h, _, err := procWinDivertOpen.Call(
		uintptr(unsafe.Pointer(cf)),
		uintptr(layer),
		uintptr(uint16(uint32(uint16(priority)))), // INT16, sign-extended
		uintptr(flags),
	)
	if h == 0 || h == ^uintptr(0) { // NULL or INVALID_HANDLE_VALUE
		return nil, fmt.Errorf("WinDivertOpen(%q): %w", filter, err)
	}
	return &wdHandle{h: windows.Handle(h)}, nil
}

// recv reads one packet or event. pkt may be nil/empty for event-only
// layers (FLOW): pPacket is optional in the C API.
func (w *wdHandle) recv(pkt []byte) (n int, addr wdAddr, ok bool, err error) {
	var raw [wdAddrTotalLen]byte
	var recvLen uint32
	var pPtr uintptr
	if len(pkt) > 0 {
		pPtr = uintptr(unsafe.Pointer(&pkt[0]))
	}
	r, _, e := procWinDivertRecv.Call(
		uintptr(w.h),
		pPtr,
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(&raw[0])),
	)
	if r == 0 {
		// ERROR_IO_PENDING / ERROR_NO_DATA are not fatal for us.
		return 0, addr, false, e
	}
	return int(recvLen), decodeAddr(raw[:]), true, nil
}

// send injects a packet with the given address state.
func (w *wdHandle) send(pkt []byte, rawAddr []byte) error {
	var sentLen uint32
	r, _, e := procWinDivertSend.Call(
		uintptr(w.h),
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&sentLen)),
		uintptr(unsafe.Pointer(&rawAddr[0])),
	)
	if r == 0 {
		return e
	}
	return nil
}

// setQueueTime tunes the internal queue (ms) to bound latency.
func (w *wdHandle) setQueueTime(ms uint64) error {
	r, _, e := procWinDivertSetParam.Call(
		uintptr(w.h), uintptr(wdParamQueueTime), uintptr(ms),
	)
	if r == 0 {
		return e
	}
	return nil
}

// shutdownRecv stops the recv side, unblocking a pending recv loop.
func (w *wdHandle) shutdownRecv() {
	_, _, _ = procWinDivertShutdown.Call(uintptr(w.h), 1) // WINDIVERT_SHUTDOWN_RECV
}

// close releases the handle.
func (w *wdHandle) close() {
	_, _, _ = procWinDivertClose.Call(uintptr(w.h))
}

// calcChecksums recomputes every checksum in the packet in place.
func calcChecksums(pkt []byte, rawAddr []byte) {
	_, _, _ = procWinDivertCalcChecksums.Call(
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&rawAddr[0])),
		uintptr(wdCalcChecksumsAll),
	)
}
