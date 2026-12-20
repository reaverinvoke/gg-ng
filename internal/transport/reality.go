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
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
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
	uc := utls.UClient(raw, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, //nolint:gosec // the handshake completes against the camouflage Dest cert; REALITY auth is independent
		NextProtos:         []string{"http/1.1"},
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

	// Fresh 32 random bytes: salt for HKDF and nonce for the auth seal.
	rnd := make([]byte, 32)
	if _, err := rand.Read(rnd); err != nil {
		raw.Close()
		return nil, err
	}

	// Ephemeral X25519 auth key pair + shared secret with the server PBK.
	ephSeed := make([]byte, 32)
	if _, err := rand.Read(ephSeed); err != nil {
		raw.Close()
		return nil, err
	}
	priv, err := ecdh.X25519().NewPrivateKey(ephSeed)
	if err != nil {
		raw.Close()
		return nil, err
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
	shared, err := priv.ECDH(serverPub)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("reality: ECDH: %w", err)
	}
	authKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, rnd[:20], []byte("REALITY")), authKey); err != nil {
		raw.Close()
		return nil, err
	}

	// Plaintext: client version, unix time, short ID (zero-padded to 8).
	pt := make([]byte, 16)
	copy(pt[0:4], realityClientVer[:])
	binary.BigEndian.PutUint32(pt[4:8], uint32(time.Now().Unix()))
	sid, _ := hex.DecodeString(n.SID)
	if len(sid) > 8 {
		raw.Close()
		return nil, fmt.Errorf("reality: short id longer than 8 bytes")
	}
	copy(pt[8:8+len(sid)], sid)

	// Mutate the hello: our random, zeroed sessionId, auth key share.
	hello.Random = rnd
	hello.SessionId = make([]byte, 32)
	setAuthKeyShare(hello, priv.PublicKey().Bytes())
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
	// The AAD is the marshaled hello with a zeroed sessionId — exactly what
	// the reference server sees after zeroing the sessionId in place.
	out := aead.Seal(nil, rnd[20:32], pt, hello.Raw)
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

// setAuthKeyShare points the plain X25519 key share at the REALITY auth
// public key (adding one when the fingerprint lacks it).
func setAuthKeyShare(hello *utls.PubClientHelloMsg, authPub []byte) {
	for i, ks := range hello.KeyShares {
		if ks.Group == utls.X25519 {
			hello.KeyShares[i].Data = authPub
			return
		}
	}
	hello.KeyShares = append(hello.KeyShares, utls.KeyShare{Group: utls.X25519, Data: authPub})
}
