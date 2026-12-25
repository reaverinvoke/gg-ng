// REALITY client, implemented against the wire contract of the public
// XTLS/REALITY reference server (github.com/xtls/reality, a crypto/tls
// fork used here for testing):
//
//   - the ClientHello carries an X25519MLKEM768 key share (required by the
//     reference server) plus a plain X25519 share whose public key is our
//     ephemeral REALITY auth key;
//   - AuthKey = HKDF-SHA256(ECDH(ephPriv, serverPBK), salt=random[:20],
//     info="REALITY", 32 bytes);
//   - the 32-byte SessionId = AES-128/256-GCM-Seal(AuthKey, nonce=random[20:32],
//     plaintext = clientVer(4) || unixTime(4) || shortId(8),
//     AAD = the marshaled ClientHello with the sessionId zeroed — the
//     reference server zeroes the sessionId in place before verifying, so
//     the AAD it uses is exactly the zeroed hello);
//   - the TLS 1.3 handshake itself completes against the camouflage Dest
//     certificate; application data afterwards goes to the REALITY server.
package transport

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/gg-ng/gg-ng/internal/link"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/hkdf"
)

// realityClientVer is the 4-byte client version stamp the server may bound
// with MinClientVer/MaxClientVer (0.2.0 in the spec's Value() encoding).
var realityClientVer = [4]byte{0, 2, 0, 0}

// realityDial wraps raw in a REALITY-authenticated uTLS connection.
func realityDial(ctx context.Context, raw net.Conn, n *link.Node) (net.Conn, error) {
	sni := n.SNI
	if sni == "" {
		sni = n.Host
	}
	pbkBytes, err := base64.RawURLEncoding.DecodeString(n.PBK)
	if err != nil || len(pbkBytes) != 32 {
		raw.Close()
		return nil, fmt.Errorf("reality: bad pbk %q", n.PBK)
	}
	serverPub, err := ecdh.X25519().NewPublicKey(pbkBytes)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("reality: pbk is not a valid X25519 key: %w", err)
	}
	sid, _ := hex.DecodeString(n.SID)
	if len(sid) > 8 {
		raw.Close()
		return nil, fmt.Errorf("reality: short id longer than 8 bytes")
	}

	// The REALITY auth key is derived from the ECDH between the SERVER's
	// reality private key and the ClientHello's own X25519 key share — so
	// the handshake key pair must be uTLS's own (never replace the share
	// data, or the post-ServerHello key schedule diverges → bad record MAC).
	var authKey []byte
	uc := utls.UClient(raw, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, //nolint:gosec // verified below via the REALITY cert HMAC
		NextProtos:         []string{"http/1.1"},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 || authKey == nil {
				return errors.New("reality: no server certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("reality: bad server certificate: %w", err)
			}
			// A real REALITY server signs its ephemeral synthetic cert with
			// HMAC-SHA512(authKey, ed25519 pub); anything else means we are
			// talking to the camouflage dest (MITM or misconfiguration).
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return errors.New("reality: server certificate is not the REALITY ephemeral cert")
			}
			h := hmac.New(sha512.New, authKey)
			h.Write(pub)
			if !bytes.Equal(h.Sum(nil), cert.Signature) {
				return errors.New("reality: received real certificate (MITM or redirection)")
			}
			return nil
		},
	}, utls.HelloChrome_Auto)
	if err := uc.BuildHandshakeState(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("reality: build hello: %w", err)
	}
	hello := uc.HandshakeState.Hello
	if hello == nil {
		raw.Close()
		return nil, fmt.Errorf("reality: hello unavailable")
	}
	ecdhe := uc.HandshakeState.State13.KeyShareKeys.Ecdhe
	if ecdhe == nil {
		ecdhe = uc.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
	}
	if ecdhe == nil {
		raw.Close()
		return nil, fmt.Errorf("reality: fingerprint %s has no TLS 1.3 key share", uc.ClientHelloID.Client)
	}
	shared, err := ecdhe.ECDH(serverPub)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("reality: ECDH: %w", err)
	}
	authKey = make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, hello.Random[:20], []byte("REALITY")), authKey); err != nil {
		raw.Close()
		return nil, err
	}

	// Plaintext: client version, unix time, short ID (zero-padded to 8).
	pt := make([]byte, 16)
	copy(pt[0:4], realityClientVer[:])
	binary.BigEndian.PutUint32(pt[4:8], uint32(time.Now().Unix()))
	copy(pt[8:8+len(sid)], sid)

	// Zero the sessionId in the marshaled hello: the server verifies the
	// seal with the zeroed hello as AAD.
	hello.SessionId = make([]byte, 32)
	if err := uc.MarshalClientHello(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("reality: marshal hello: %w", err)
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		raw.Close()
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		raw.Close()
		return nil, err
	}
	out := aead.Seal(nil, hello.Random[20:32], pt, hello.Raw)
	hello.SessionId = out
	if err := uc.MarshalClientHello(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("reality: marshal hello with auth: %w", err)
	}
	if err := uc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("reality handshake: %w", err)
	}
	return uc, nil
}
