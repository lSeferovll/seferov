// Package torsocks implements just the client side of SOCKS5 CONNECT
// (RFC 1928, no-auth) needed to reach a .onion address through Tor's local
// SocksPort. Hand-rolled instead of importing golang.org/x/net/proxy to
// keep this project's zero-third-party-dependency property.
package torsocks

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
)

// Dial connects to targetHost:targetPort through a SOCKS5 proxy (e.g.
// Tor's default 127.0.0.1:9050) using the CONNECT command with the
// domain-name address type — this is what lets Tor resolve .onion
// addresses itself rather than the caller trying (and failing) to resolve
// them via normal DNS.
func Dial(proxyAddr, targetHost string, targetPort uint16) (net.Conn, error) {
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()

	// Greeting: SOCKS version 5, 1 method offered, "no auth" (0x00).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		return nil, errors.New("torsocks: proxy did not accept the no-auth method")
	}

	// CONNECT request: ver=5, cmd=1 (CONNECT), rsv=0, atyp=3 (domain name).
	hostBytes := []byte(targetHost)
	if len(hostBytes) > 255 {
		return nil, errors.New("torsocks: target host name too long")
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(hostBytes))}
	req = append(req, hostBytes...)
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, targetPort)
	req = append(req, portBytes...)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	if head[0] != 0x05 {
		return nil, errors.New("torsocks: invalid SOCKS version in reply")
	}
	if head[1] != 0x00 {
		return nil, socksError(head[1])
	}

	// Consume the variable-length bound-address field we don't need.
	switch head[3] {
	case 0x01: // IPv4
		if err := discard(conn, 4+2); err != nil {
			return nil, err
		}
	case 0x03: // domain name
		lenB := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenB); err != nil {
			return nil, err
		}
		if err := discard(conn, int(lenB[0])+2); err != nil {
			return nil, err
		}
	case 0x04: // IPv6
		if err := discard(conn, 16+2); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("torsocks: unknown address type in reply")
	}

	ok = true
	return conn, nil
}

func discard(r io.Reader, n int) error {
	_, err := io.ReadFull(r, make([]byte, n))
	return err
}

func socksError(code byte) error {
	messages := map[byte]string{
		0x01: "general SOCKS server failure",
		0x02: "connection not allowed by ruleset",
		0x03: "network unreachable",
		0x04: "host unreachable",
		0x05: "connection refused",
		0x06: "TTL expired",
		0x07: "command not supported",
		0x08: "address type not supported",
	}
	if msg, ok := messages[code]; ok {
		return errors.New("torsocks: " + msg)
	}
	return errors.New("torsocks: unknown SOCKS error code")
}
