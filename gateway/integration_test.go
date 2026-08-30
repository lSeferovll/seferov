package main

import (
	"crypto/sha256"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"nova"
	"nova/internal/protocol"
	"nova/internal/ws"
)

func solveChallenge(ch nova.Challenge) []byte {
	for i := uint32(0); ; i++ {
		nonce := []byte{byte(i), byte(i >> 8), byte(i >> 16), byte(i >> 24)}
		buf := append(append(append([]byte{}, ch.ID[:]...), ch.Token...), nonce...)
		sum := sha256.Sum256(buf)
		if nova.HasLeadingZeroBits(sum[:], ch.Difficulty) {
			return nonce
		}
	}
}

func dialGatewayTest(t *testing.T, rawURL string, peerID string) *ws.Conn {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ws.DialClient(conn, u.Host, "/ws")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })

	_, raw, err := c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	env, err := protocol.DecodePadded(raw)
	if err != nil || env.Type != protocol.MsgPoWChallenge {
		t.Fatalf("expected PoW challenge: %v", err)
	}
	var ch nova.Challenge
	if err := json.Unmarshal(env.Payload, &ch); err != nil {
		t.Fatal(err)
	}
	if err := sendEnvelope(c, protocol.MsgPoWSolution, struct {
		Nonce []byte `json:"nonce"`
	}{solveChallenge(ch)}); err != nil {
		t.Fatal(err)
	}
	if err := sendEnvelope(c, protocol.MsgHello, struct {
		PeerID string `json:"peer_id"`
	}{peerID}); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestGatewayEndToEndWebSocketHandshakeAndRelay(t *testing.T) {
	srv, err := newServer()
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(http.HandlerFunc(srv.handleWS))
	defer httpSrv.Close()

	alice := dialGatewayTest(t, httpSrv.URL, "alice-test")
	bob := dialGatewayTest(t, httpSrv.URL, "bob-test")

	payload := struct {
		ToPeerID string `json:"to_peer_id"`
		Value    string `json:"value"`
	}{"bob-test", "hello"}
	if err := sendEnvelope(alice, protocol.MsgRatchet, payload); err != nil {
		t.Fatal(err)
	}

	_ = bob.SetDeadline(time.Now().Add(2 * time.Second))
	_, raw, err := bob.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	env, err := protocol.DecodePadded(raw)
	if err != nil {
		t.Fatal(err)
	}
	if env.Type != protocol.MsgRatchet {
		t.Fatalf("expected relay, got %s", env.Type)
	}
	var got struct {
		ToPeerID string `json:"to_peer_id"`
		Value    string `json:"value"`
	}
	if err := json.Unmarshal(env.Payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.ToPeerID != "bob-test" || got.Value != "hello" {
		t.Fatalf("unexpected relay: %+v", got)
	}
	_ = bob.SetDeadline(time.Time{})
}
