package transport

// Verifies that the reflection drain finds the internal TLS buffers of the
// utls conn (input/rawInput) — if these lookups fail silently, the XTLS
// splice loses bytes and the inner TLS breaks intermittently.

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"reflect"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestTLSBufferedFindsUTLSBuffers(t *testing.T) {
	// A plain crypto/tls conn shares the same internal layout family.
	inner, _ := net.Pipe()
	tc := tls.Client(inner, &tls.Config{})
	v := reflect.ValueOf(tc).Elem()
	f1 := v.FieldByName("input")
	f2 := v.FieldByName("rawInput")
	if !f1.IsValid() || !f2.IsValid() {
		t.Fatal("crypto/tls: input/rawInput not reachable via FieldByName")
	}

	uc := utls.UClient(inner, &utls.Config{}, utls.HelloChrome_Auto)
	// A fresh conn has empty buffers: tlsBuffered returns nil, but the
	// MECHANISM must reach them (they live in the embedded *tls.Conn —
	// losing this lookup silently loses spliced bytes).
	emb := reflect.ValueOf(uc).Elem().FieldByName("Conn")
	if !emb.IsValid() || emb.Kind() != reflect.Ptr || emb.IsNil() {
		t.Fatal("utls.UConn embedded Conn unreachable")
	}
	innerConn := emb.Elem()
	for _, name := range []string{"input", "rawInput"} {
		f := innerConn.FieldByName(name)
		if !f.IsValid() || !f.CanAddr() || f.Kind() != reflect.Struct {
			t.Fatalf("utls conn: %s not reachable: valid=%v addr=%v", name, f.IsValid(), f.CanAddr())
		}
	}
	if got := tlsBuffered(uc); got != nil {
		t.Logf("drain returned %d buffers on a fresh conn", len(got))
	}
	_ = io.EOF
	_ = bytes.MinRead
}
