// Package ws implements just enough of RFC 6455 (WebSocket) to run this
// project's gateway/client protocol: handshake, text/binary/ping/pong/close
// frames, client-frame masking. Implemented directly against net/http+net
// rather than a third-party library (gorilla/websocket etc.) so the whole
// project keeps zero non-stdlib Go dependencies — the same reasoning
// hkdf.go gives for hand-rolling HKDF instead of importing one.
//
// SCOPE: fragmented messages (FIN=0 continuation frames) are deliberately
// NOT supported, to keep this small enough to review by hand. Callers must
// keep single messages under MaxFramePayload; the protocol package's
// padding buckets top out well under that limit, so this is not a
// practical restriction for this project's own traffic.
//
// UNEXECUTED DISCLOSURE: written without a Go toolchain available in this
// environment (see KNOWN_LIMITATIONS.md) — never compiled or run. Run
// `go build ./...` and a real WebSocket client (even `websocat` or a
// browser) against gateway/main.go before trusting this.
package ws

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

type OpCode byte

const (
	OpText   OpCode = 0x1
	OpBinary OpCode = 0x2
	OpClose  OpCode = 0x8
	OpPing   OpCode = 0x9
	OpPong   OpCode = 0xA
)

// MaxFramePayload bounds a single frame's payload size.
const MaxFramePayload = 1 << 20 // 1 MiB

var (
	ErrNotUpgrade        = errors.New("ws: request is not a websocket upgrade")
	ErrFrameTooLarge     = errors.New("ws: frame payload exceeds MaxFramePayload")
	ErrUnmaskedClient    = errors.New("ws: client frame must be masked (RFC 6455 5.1)")
	ErrFragmentedFrame   = errors.New("ws: fragmented frames are not supported")
	ErrConnectionClosed  = errors.New("ws: connection closed")
	ErrHandshakeMismatch = errors.New("ws: Sec-WebSocket-Accept mismatch (possible MITM or proxy interference)")
	ErrInvalidFrame      = errors.New("ws: invalid frame")
	ErrInvalidControl    = errors.New("ws: invalid control frame")
)

// Conn wraps a hijacked/dialed connection speaking WebSocket framing.
// Server-side frames sent are unmasked; client-side frames sent are masked
// per RFC 6455 5.1 — isServerSide controls which.
type Conn struct {
	rw           *bufio.ReadWriter
	nc           net.Conn
	isServerSide bool
	writeMu      sync.Mutex
}

// Upgrade performs the server-side WebSocket handshake and hijacks the
// underlying connection. The caller must not use w after this succeeds.
func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!headerContainsToken(r.Header.Get("Connection"), "upgrade") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" {
		return nil, ErrNotUpgrade
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	decodedKey, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decodedKey) != 16 {
		return nil, ErrNotUpgrade
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("ws: ResponseWriter does not support hijacking")
	}
	nc, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}

	accept := computeAccept(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		nc.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		nc.Close()
		return nil, err
	}
	return &Conn{rw: rw, nc: nc, isServerSide: true}, nil
}

// DialClient performs the client-side handshake over an already-dialed
// net.Conn (e.g. one obtained via internal/torsocks against a Tor SOCKS5
// proxy). host/path build the HTTP Upgrade request.
func DialClient(nc net.Conn, host, path string) (*Conn, error) {
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)

	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"

	rw := bufio.NewReadWriter(bufio.NewReader(nc), bufio.NewWriter(nc))
	if _, err := rw.WriteString(req); err != nil {
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		return nil, err
	}

	statusLine, err := rw.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !strings.Contains(statusLine, "101") {
		return nil, errors.New("ws: server did not return 101 Switching Protocols: " + strings.TrimSpace(statusLine))
	}
	var acceptGot string
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if idx := strings.Index(line, ":"); idx > 0 {
			name := strings.TrimSpace(line[:idx])
			val := strings.TrimSpace(line[idx+1:])
			if strings.EqualFold(name, "Sec-WebSocket-Accept") {
				acceptGot = val
			}
		}
	}
	if acceptGot != computeAccept(key) {
		return nil, ErrHandshakeMismatch
	}
	return &Conn{rw: rw, nc: nc, isServerSide: false}, nil
}

func computeAccept(key string) string {
	h := sha1.New()
	h.Write([]byte(key))
	h.Write([]byte(wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(header, token string) bool {
	for _, part := range strings.Split(header, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// ReadMessage reads one complete message, transparently answering pings
// with pongs and surfacing a close frame as ErrConnectionClosed.
func (c *Conn) ReadMessage() (OpCode, []byte, error) {
	for {
		op, payload, err := c.readFrame()
		if err != nil {
			return 0, nil, err
		}
		switch op {
		case OpPing:
			if err := c.writeFrame(OpPong, payload); err != nil {
				return 0, nil, err
			}
			continue
		case OpPong:
			continue
		case OpClose:
			return 0, nil, ErrConnectionClosed
		default:
			return op, payload, nil
		}
	}
}

func (c *Conn) readFrame() (OpCode, []byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(c.rw, head); err != nil {
		return 0, nil, err
	}
	fin := head[0]&0x80 != 0
	rsv := head[0] & 0x70
	opcode := OpCode(head[0] & 0x0F)
	masked := head[1]&0x80 != 0
	payloadLen7 := head[1] & 0x7F

	if rsv != 0 {
		return 0, nil, ErrInvalidFrame
	}
	if !fin {
		return 0, nil, ErrFragmentedFrame
	}
	switch opcode {
	case OpText, OpBinary, OpClose, OpPing, OpPong:
	default:
		return 0, nil, ErrInvalidFrame
	}
	if opcode >= OpClose && !fin {
		return 0, nil, ErrInvalidControl
	}

	var payloadLen uint64
	switch payloadLen7 {
	case 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(c.rw, ext); err != nil {
			return 0, nil, err
		}
		payloadLen = uint64(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(c.rw, ext); err != nil {
			return 0, nil, err
		}
		if ext[0]&0x80 != 0 {
			return 0, nil, ErrFrameTooLarge
		}
		payloadLen = binary.BigEndian.Uint64(ext)
	default:
		payloadLen = uint64(payloadLen7)
	}
	if opcode >= OpClose && payloadLen > 125 {
		return 0, nil, ErrInvalidControl
	}
	if payloadLen > MaxFramePayload {
		return 0, nil, ErrFrameTooLarge
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(c.rw, maskKey[:]); err != nil {
			return 0, nil, err
		}
	} else if c.isServerSide {
		return 0, nil, ErrUnmaskedClient
	}

	payload := make([]byte, int(payloadLen))
	if _, err := io.ReadFull(c.rw, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return opcode, payload, nil
}

// WriteMessage writes one unfragmented message frame.
func (c *Conn) WriteMessage(op OpCode, payload []byte) error {
	return c.writeFrame(op, payload)
}

func (c *Conn) writeFrame(op OpCode, payload []byte) error {
	if len(payload) > MaxFramePayload {
		return ErrFrameTooLarge
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	var header []byte
	first := byte(0x80) | byte(op) // FIN=1

	switch {
	case len(payload) < 126:
		header = []byte{first, byte(len(payload))}
	case len(payload) <= 0xFFFF:
		header = make([]byte, 4)
		header[0] = first
		header[1] = 126
		binary.BigEndian.PutUint16(header[2:], uint16(len(payload)))
	default:
		header = make([]byte, 10)
		header[0] = first
		header[1] = 127
		binary.BigEndian.PutUint64(header[2:], uint64(len(payload)))
	}

	if !c.isServerSide {
		header[1] |= 0x80
		var maskKey [4]byte
		if _, err := rand.Read(maskKey[:]); err != nil {
			return err
		}
		masked := make([]byte, len(payload))
		for i, b := range payload {
			masked[i] = b ^ maskKey[i%4]
		}
		if _, err := c.rw.Write(header); err != nil {
			return err
		}
		if _, err := c.rw.Write(maskKey[:]); err != nil {
			return err
		}
		if _, err := c.rw.Write(masked); err != nil {
			return err
		}
	} else {
		if _, err := c.rw.Write(header); err != nil {
			return err
		}
		if _, err := c.rw.Write(payload); err != nil {
			return err
		}
	}
	return c.rw.Flush()
}

func (c *Conn) Close() error {
	_ = c.writeFrame(OpClose, nil)
	return c.nc.Close()
}

// SetDeadline forwards to the underlying connection. Callers MUST use this
// on any long-lived connection: once ws.Upgrade hijacks a connection, the
// owning http.Server's own timeouts no longer apply to it — from that
// point on, nothing enforces a deadline unless application code sets one
// explicitly. Without this, a client that completes the handshake and then
// sends nothing ties up server resources indefinitely (a slow-loris-style
// resource-exhaustion attack). See gateway/main.go's use of this alongside
// handshakeTimeout/idleTimeout.
func (c *Conn) SetDeadline(t time.Time) error {
	return c.nc.SetDeadline(t)
}
