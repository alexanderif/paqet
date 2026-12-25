// Package prefix builds the first-payload prefix a client sends before
// any KCP data, and recognizes that prefix on the receiving side so it
// can be discarded instead of entering KCP.
package prefix

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// ClientHello returns a fresh TLS ClientHello record for the given SNI,
// generated with the standard library TLS stack. Every call produces a
// new random and session id, like a real client starting a handshake
// that never completes.
func ClientHello(sni string) ([]byte, error) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	cfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // the handshake is never completed or verified
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS12,
		// Without this, Go's default post-quantum key share makes the
		// ClientHello ~1600 bytes, larger than one packet. Classic
		// groups keep it around 300 bytes.
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	go func() {
		// Writes the ClientHello, then blocks waiting for a ServerHello
		// that never comes; closing the pipe ends it.
		_ = tls.Client(client, cfg).Handshake()
	}()

	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		return nil, fmt.Errorf("prefix: read ClientHello header: %w", err)
	}
	if header[0] != 0x16 {
		return nil, fmt.Errorf("prefix: unexpected TLS record type %d", header[0])
	}
	n := int(binary.BigEndian.Uint16(header[3:5]))
	if n == 0 || n > 16384 {
		return nil, fmt.Errorf("prefix: invalid ClientHello length %d", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(server, body); err != nil {
		return nil, fmt.Errorf("prefix: read ClientHello body: %w", err)
	}
	return append(header, body...), nil
}

// IsClientHello reports whether payload is exactly one TLS ClientHello
// record, as produced by ClientHello. KCP payloads are encrypted, so a
// real data packet matching this shape is not a practical concern; the
// length checks keep accidental matches out.
func IsClientHello(payload []byte) bool {
	if len(payload) < 9 {
		return false
	}
	if payload[0] != 0x16 || payload[1] != 0x03 {
		return false
	}
	if int(binary.BigEndian.Uint16(payload[3:5])) != len(payload)-5 {
		return false
	}
	// Handshake header: type client_hello (1) + 3-byte length that must
	// cover the rest of the record.
	if payload[5] != 0x01 {
		return false
	}
	hsLen := int(payload[6])<<16 | int(payload[7])<<8 | int(payload[8])
	return hsLen == len(payload)-9
}
