package ws

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func testConn(frame []byte, serverSide bool) *Conn {
	return &Conn{
		rw:           bufio.NewReadWriter(bufio.NewReader(bytes.NewReader(frame)), bufio.NewWriter(&bytes.Buffer{})),
		isServerSide: serverSide,
	}
}

func TestReadFrameRejectsRSVBits(t *testing.T) {
	c := testConn([]byte{0xC2, 0x00}, true) // FIN + RSV1 + binary
	_, _, err := c.readFrame()
	if !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame, got %v", err)
	}
}

func TestReadFrameRejectsInvalidOpcode(t *testing.T) {
	c := testConn([]byte{0x83, 0x00}, true) // reserved opcode 0x3
	_, _, err := c.readFrame()
	if !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame, got %v", err)
	}
}

func TestReadFrameRejectsOversizedUint64LengthWithoutOverflow(t *testing.T) {
	frame := []byte{0x82, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	c := testConn(frame, true)
	_, _, err := c.readFrame()
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
}

func TestReadFrameRejectsOversizedControlFrame(t *testing.T) {
	frame := append([]byte{0x89, 126, 0, 126}, make([]byte, 126)...)
	c := testConn(frame, true)
	_, _, err := c.readFrame()
	if !errors.Is(err, ErrInvalidControl) {
		t.Fatalf("expected ErrInvalidControl, got %v", err)
	}
}

func TestReadFrameRequiresMaskOnServer(t *testing.T) {
	c := testConn([]byte{0x82, 0x01, 'x'}, true)
	_, _, err := c.readFrame()
	if !errors.Is(err, ErrUnmaskedClient) {
		t.Fatalf("expected ErrUnmaskedClient, got %v", err)
	}
}

func TestUpgradeRejectsShortWebSocketKey(t *testing.T) {
	// RFC 6455 4.1: Sec-WebSocket-Key must be a 16-byte value, base64
	// encoded. The prior version of this file only checked the header was
	// non-empty, accepting any string at all. This test replaces a
	// vacuous placeholder (which asserted a fact about encoding/base64
	// itself, not about this package's Upgrade logic) with a real check
	// against Upgrade's actual validation.
	req := httptest.NewRequest(http.MethodGet, "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("too-short")))

	rec := httptest.NewRecorder()
	_, err := Upgrade(rec, req)
	if !errors.Is(err, ErrNotUpgrade) {
		t.Fatalf("expected ErrNotUpgrade for a non-16-byte key, got %v", err)
	}
}

func TestUpgradeRejectsWrongVersion(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "8") // pre-RFC6455 draft version
	key := make([]byte, 16)
	req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(key))

	rec := httptest.NewRecorder()
	_, err := Upgrade(rec, req)
	if !errors.Is(err, ErrNotUpgrade) {
		t.Fatalf("expected ErrNotUpgrade for wrong Sec-WebSocket-Version, got %v", err)
	}
}
