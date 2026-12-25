package transport

// Fake vision server: validates the client's padding records (UUID +
// headers), echoes content as padded records and finishes with a Direct
// record followed by spliced raw bytes — the reference server's exact
// downlink behavior for a TLS-in-TLS stream.

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func TestVisionRoundTripWithSplice(t *testing.T) {
	uuid := bytes.Repeat([]byte{0xA5}, 16)
	cli, srv := net.Pipe()

	go func() {
		defer srv.Close()
		// Client's first record must start with the UUID.
		head := make([]byte, 16+5)
		if _, err := io.ReadFull(srv, head); err != nil {
			return
		}
		if !bytes.Equal(head[:16], uuid) {
			return
		}
		if head[16] != 0 { // padding continue
			return
		}
		contentLen := int(head[17])<<8 | int(head[18])
		paddingLen := int(head[19])<<8 | int(head[20])
		payload := make([]byte, contentLen+paddingLen)
		if _, err := io.ReadFull(srv, payload); err != nil {
			return
		}
		// Echo content as one padded record, then a Direct record whose
		// content plus raw bytes continue the spliced stream.
		rec := append([]byte{}, uuid...)
		rec = append(rec, 0, 0x00, 0x04, 0x00, 0x01)
		rec = append(rec, payload[:4]...)
		rec = append(rec, 0xFF)
		direct := []byte{2, 0x00, 0x02, 0x00, 0x00, 'O', 'K'}
		if _, err := srv.Write(append(rec, direct...)); err != nil {
			return
		}
		srv.Write([]byte("spliced")) // XTLS splice: outside the outer TLS
	}()

	vc := NewVisionConn(cli, uuid, cli)
	if _, err := vc.Write(bytes.Repeat([]byte{0x42}, 4)); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(vc)
	if err != nil {
		t.Fatal(err)
	}
	want := append(bytes.Repeat([]byte{0x42}, 4), 'O', 'K')
	want = append(want, []byte("spliced")...)
	if !bytes.Equal(got, want) {
		t.Errorf("vision round trip: got %q, want %q", got, want)
	}
}

func TestVisionDirectSpliceAfterLargeRecord(t *testing.T) {
	uuid := []byte("0123456789abcdef")
	srv, cli := net.Pipe()
	go func() {
		defer srv.Close()
		rec := make([]byte, 16+5)
		copy(rec, uuid)
		binary.BigEndian.PutUint16(rec[17:19], 0xFFFF)
		// Content delivered via the Direct record; padding skipped.
		rec[16] = 2
		payload := bytes.Repeat([]byte{0x7E}, 0xFFFF)
		raw := []byte("tail")
		srv.Write(append(append(rec, payload...), raw...))
	}()
	vc := NewVisionConn(cli, uuid, cli)
	got := make([]byte, 0xFFFF+4)
	if _, err := io.ReadFull(vc, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:0xFFFF], bytes.Repeat([]byte{0x7E}, 0xFFFF)) || !bytes.Equal(got[0xFFFF:], []byte("tail")) {
		t.Error("splice payload mismatch")
	}
}
