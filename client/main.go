// Command nova-client is a minimal CLI client demonstrating the full
// handshake + encrypted messaging flow against nova-gateway, reached ONLY
// through Tor (a hand-rolled SOCKS5 CONNECT to the .onion address — see
// internal/torsocks). It is intentionally minimal (terminal I/O, single
// peer per run, no ratchet-state persistence across restarts) to keep this
// pass reviewable; see KNOWN_LIMITATIONS.md for what a real client app
// would still need on top of this.
//
// UNEXECUTED DISCLOSURE: written without a Go toolchain available in this
// environment (see KNOWN_LIMITATIONS.md) — never compiled or run.
package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"nova"
	"nova/internal/protocol"
	"nova/internal/torsocks"
	"nova/internal/ws"
)

const (
	numOPKsToPublish       = 10
	clientCoverMinInterval = 15 * time.Second
	clientCoverMaxInterval = 45 * time.Second
)

func main() {
	onionAddr := flag.String("onion", "", "gateway .onion:port, e.g. abcdef....onion:80")
	torProxy := flag.String("tor-proxy", "127.0.0.1:9050", "Tor SOCKS5 proxy address")
	myID := flag.String("id", "", "your peer_id (opaque — see docs/METADATA_AND_ANONYMITY.md before choosing one tied to a real identity)")
	peerID := flag.String("peer", "", "peer_id to message (optional; omit to publish your bundle and just listen for incoming handshakes)")
	flag.Parse()

	if *onionAddr == "" || *myID == "" {
		fmt.Println("usage: nova-client -onion <addr.onion:port> -id <your-peer-id> [-peer <their-peer-id>] [-tor-proxy host:port]")
		os.Exit(2)
	}

	host, portStr, err := net.SplitHostPort(*onionAddr)
	if err != nil {
		log.Fatalf("invalid -onion address: %v", err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		log.Fatalf("invalid port in -onion address: %v", err)
	}

	log.Printf("dialing %s via Tor SOCKS5 proxy %s ...", *onionAddr, *torProxy)
	tcpConn, err := torsocks.Dial(*torProxy, host, uint16(portNum))
	if err != nil {
		log.Fatalf("failed to connect via Tor (is the Tor daemon running with SocksPort enabled?): %v", err)
	}

	conn, err := ws.DialClient(tcpConn, *onionAddr, "/ws")
	if err != nil {
		log.Fatalf("websocket handshake failed: %v", err)
	}
	defer conn.Close()
	log.Println("connected.")

	identity, err := nova.GenerateIdentityKeyPair()
	if err != nil {
		log.Fatalf("identity generation failed: %v", err)
	}
	if !identity.VerifyBinding() {
		log.Fatalf("BUG: freshly generated identity failed its own binding check")
	}
	spk, err := nova.GenerateSignedPreKey(1, identity)
	if err != nil {
		log.Fatalf("spk generation failed: %v", err)
	}

	if err := doPoW(conn); err != nil {
		log.Fatalf("proof-of-work exchange failed: %v", err)
	}

	if err := sendEnvelope(conn, protocol.MsgHello, struct {
		PeerID string `json:"peer_id"`
	}{PeerID: *myID}); err != nil {
		log.Fatalf("failed to send HELLO: %v", err)
	}

	if err := sendEnvelope(conn, protocol.MsgPublishBundle, struct {
		IdentitySigPub     []byte `json:"identity_sig_pub"`
		IdentityDHPub      []byte `json:"identity_dh_pub"`
		IdentityBindingSig []byte `json:"identity_binding_sig"`
		SPKID              uint32 `json:"spk_id"`
		SPKPub             []byte `json:"spk_pub"`
		SPKSig             []byte `json:"spk_sig"`
	}{
		IdentitySigPub:     identity.SigPub,
		IdentityDHPub:      identity.DHPub.Bytes(),
		IdentityBindingSig: identity.BindingSig,
		SPKID:              spk.ID,
		SPKPub:             spk.Pub.Bytes(),
		SPKSig:             spk.Sig,
	}); err != nil {
		log.Fatalf("failed to publish bundle: %v", err)
	}
	log.Printf("published bundle for peer_id=%q", *myID)

	myOPKs := nova.NewOPKStore() // client-side: this device's own unconsumed private prekeys
	if err := publishOPKs(conn, myOPKs); err != nil {
		log.Fatalf("failed to publish one-time prekeys: %v", err)
	}

	var ratchet *nova.DoubleRatchetState

	if *peerID != "" {
		r, err := initiateHandshake(conn, identity, *peerID)
		if err != nil {
			log.Fatalf("handshake with %q failed: %v", *peerID, err)
		}
		ratchet = r
		log.Printf("handshake sent to %q — type a message and press enter.", *peerID)
	} else {
		log.Println("no -peer given: published bundle and listening for incoming handshakes only.")
	}

	go clientCoverTrafficLoop(conn)
	go receiveLoop(conn, identity, spk, myOPKs, &ratchet)
	sendLoop(conn, *peerID, &ratchet)
}

func doPoW(conn *ws.Conn) error {
	env, err := readEnvelope(conn)
	if err != nil {
		return err
	}
	if env.Type != protocol.MsgPoWChallenge {
		return fmt.Errorf("expected POW_CHALLENGE, got %s", env.Type)
	}
	var challenge nova.Challenge
	if err := json.Unmarshal(env.Payload, &challenge); err != nil {
		return err
	}
	log.Printf("solving proof-of-work (difficulty=%d bits)...", challenge.Difficulty)
	nonce := solvePoW(challenge)
	return sendEnvelope(conn, protocol.MsgPoWSolution, struct {
		Nonce []byte `json:"nonce"`
	}{Nonce: nonce})
}

func solvePoW(ch nova.Challenge) []byte {
	for i := uint32(0); ; i++ {
		candidate := []byte{byte(i), byte(i >> 8), byte(i >> 16), byte(i >> 24)}
		buf := append(append(append([]byte{}, ch.ID[:]...), ch.Token...), candidate...)
		digest := sha256.Sum256(buf)
		if nova.HasLeadingZeroBits(digest[:], ch.Difficulty) {
			return candidate
		}
	}
}

func publishOPKs(conn *ws.Conn, store *nova.OPKStore) error {
	type opkOut struct {
		ID  uint32 `json:"id"`
		Pub []byte `json:"pub"`
	}
	var out []opkOut
	for i := uint32(1); i <= numOPKsToPublish; i++ {
		opk, err := nova.GenerateOneTimePreKey(i)
		if err != nil {
			return err
		}
		store.Add(opk) // keep the PRIVATE half locally; only Pub goes over the wire below
		out = append(out, opkOut{ID: opk.ID, Pub: opk.Pub.Bytes()})
	}
	return sendEnvelope(conn, protocol.MsgPublishOPKs, struct {
		OPKs []opkOut `json:"opks"`
	}{OPKs: out})
}

func initiateHandshake(conn *ws.Conn, identity *nova.IdentityKeyPair, peerID string) (*nova.DoubleRatchetState, error) {
	if err := sendEnvelope(conn, protocol.MsgFetchBundle, struct {
		PeerID string `json:"peer_id"`
	}{PeerID: peerID}); err != nil {
		return nil, err
	}

	env, err := readEnvelope(conn)
	if err != nil {
		return nil, err
	}
	if env.Type != protocol.MsgBundle {
		return nil, fmt.Errorf("expected BUNDLE, got %s", env.Type)
	}
	var b struct {
		IdentitySigPub     []byte  `json:"identity_sig_pub"`
		IdentityDHPub      []byte  `json:"identity_dh_pub"`
		IdentityBindingSig []byte  `json:"identity_binding_sig"`
		SPKPub             []byte  `json:"spk_pub"`
		SPKSig             []byte  `json:"spk_sig"`
		OPKID              *uint32 `json:"opk_id,omitempty"`
		OPKPub             []byte  `json:"opk_pub,omitempty"`
	}
	if err := json.Unmarshal(env.Payload, &b); err != nil {
		return nil, err
	}

	spkPub, err := parsePub(b.SPKPub)
	if err != nil {
		return nil, err
	}
	bobDHPub, err := parsePub(b.IdentityDHPub)
	if err != nil {
		return nil, err
	}
	if !nova.VerifyIdentityBinding(b.IdentitySigPub, bobDHPub, b.IdentityBindingSig) {
		return nil, fmt.Errorf("SECURITY: peer's identity binding signature failed verification — refusing to proceed")
	}
	if !nova.VerifySignedPreKey(spkPub, b.SPKSig, b.IdentitySigPub) {
		return nil, fmt.Errorf("SECURITY: peer's signed prekey failed verification — refusing to proceed")
	}
	// A real deployment belongs here: identity.NewTrustStore() /
	// TrustOnFirstUse(peerID, b.IdentitySigPub), persisted locally, so a
	// changed signing key on a later run is detected rather than silently
	// trusted. This minimal demo client has no persistent local state to
	// pin against across runs yet — flagged, not silently skipped; see
	// KNOWN_LIMITATIONS.md.

	var opkPub *ecdh.PublicKey
	if b.OPKPub != nil {
		opkPub, err = parsePub(b.OPKPub)
		if err != nil {
			return nil, err
		}
	}

	result, ekPub, err := nova.InitiateX3DH(identity, bobDHPub, spkPub, b.OPKID, opkPub)
	if err != nil {
		return nil, err
	}
	ratchet, err := nova.InitRatchetSender(result.MasterSecret, spkPub)
	if err != nil {
		return nil, err
	}

	err = sendEnvelope(conn, protocol.MsgX3DHInit, struct {
		ToPeerID           string  `json:"to_peer_id"`
		IdentitySigPub     []byte  `json:"identity_sig_pub"`
		IdentityDHPub      []byte  `json:"identity_dh_pub"`
		IdentityBindingSig []byte  `json:"identity_binding_sig"`
		EKPub              []byte  `json:"ek_pub"`
		OPKID              *uint32 `json:"opk_id,omitempty"`
	}{
		ToPeerID:           peerID,
		IdentitySigPub:     identity.SigPub,
		IdentityDHPub:      identity.DHPub.Bytes(),
		IdentityBindingSig: identity.BindingSig,
		EKPub:              ekPub.Bytes(),
		OPKID:              b.OPKID,
	})
	if err != nil {
		return nil, err
	}
	return ratchet, nil
}

func receiveLoop(conn *ws.Conn, identity *nova.IdentityKeyPair, spk *nova.SignedPreKey,
	myOPKs *nova.OPKStore, ratchetPtr **nova.DoubleRatchetState) {
	for {
		env, err := readEnvelope(conn)
		if err != nil {
			log.Printf("connection closed: %v", err)
			return
		}
		switch env.Type {
		case protocol.MsgCover:
			continue

		case protocol.MsgError:
			var e struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal(env.Payload, &e)
			log.Printf("server error: %s", e.Error)

		case protocol.MsgX3DHInit:
			var init struct {
				IdentitySigPub     []byte  `json:"identity_sig_pub"`
				IdentityDHPub      []byte  `json:"identity_dh_pub"`
				IdentityBindingSig []byte  `json:"identity_binding_sig"`
				EKPub              []byte  `json:"ek_pub"`
				OPKID              *uint32 `json:"opk_id,omitempty"`
			}
			if err := json.Unmarshal(env.Payload, &init); err != nil {
				continue
			}
			aliceDHPub, err := parsePub(init.IdentityDHPub)
			if err != nil {
				continue
			}
			if !nova.VerifyIdentityBinding(init.IdentitySigPub, aliceDHPub, init.IdentityBindingSig) {
				log.Printf("SECURITY: incoming handshake's identity binding failed verification — dropping")
				continue
			}
			var opk *nova.OneTimePreKey
			if init.OPKID != nil {
				if consumed, err := myOPKs.Consume(*init.OPKID); err == nil {
					opk = consumed
				}
			}
			ekPub, err := parsePub(init.EKPub)
			if err != nil {
				continue
			}
			result, err := nova.RespondX3DH(identity, spk, opk, aliceDHPub, ekPub)
			if err != nil {
				log.Printf("X3DH respond failed: %v", err)
				continue
			}
			rs, err := nova.InitRatchetReceiver(result.MasterSecret, spk.Priv)
			if err != nil {
				log.Printf("ratchet init (receiver) failed: %v", err)
				continue
			}
			*ratchetPtr = rs
			fmt.Println("\n[handshake received — session established, incoming messages will now decrypt]")
			fmt.Print("> ")

		case protocol.MsgRatchet:
			if *ratchetPtr == nil {
				log.Println("received a message but no ratchet session is established yet — dropping")
				continue
			}
			var m struct {
				DHPub      []byte `json:"dh_pub"`
				PN         uint64 `json:"pn"`
				N          uint64 `json:"n"`
				Ciphertext []byte `json:"ciphertext"`
			}
			if err := json.Unmarshal(env.Payload, &m); err != nil {
				continue
			}
			header := nova.RatchetHeader{DHPub: m.DHPub, PN: m.PN, N: m.N}
			pt, err := (*ratchetPtr).Decrypt(header, m.Ciphertext, nil)
			if err != nil {
				log.Printf("decrypt failed (dropped — possibly tampered, out-of-window, or wrong session): %v", err)
				continue
			}
			fmt.Printf("\r< %s\n> ", string(pt))
		}
	}
}

func sendLoop(conn *ws.Conn, peerID string, ratchetPtr **nova.DoubleRatchetState) {
	scanner := bufio.NewScanner(os.Stdin)
	fmt.Print("> ")
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			fmt.Print("> ")
			continue
		}
		if *ratchetPtr == nil || peerID == "" {
			fmt.Println("(no established session with a peer yet — message not sent)")
			fmt.Print("> ")
			continue
		}
		header, ct, err := (*ratchetPtr).Encrypt([]byte(line), nil)
		if err != nil {
			log.Printf("encrypt failed: %v", err)
			fmt.Print("> ")
			continue
		}
		payload := struct {
			ToPeerID   string `json:"to_peer_id"`
			DHPub      []byte `json:"dh_pub"`
			PN         uint64 `json:"pn"`
			N          uint64 `json:"n"`
			Ciphertext []byte `json:"ciphertext"`
		}{ToPeerID: peerID, DHPub: header.DHPub, PN: header.PN, N: header.N, Ciphertext: ct}
		if err := sendEnvelope(conn, protocol.MsgRatchet, payload); err != nil {
			log.Printf("send failed: %v", err)
		}
		fmt.Print("> ")
	}
}

// clientCoverTrafficLoop mirrors the gateway's server->client cover
// traffic in the client->server direction, so BOTH directions of an idle
// connection produce similarly-shaped dummy traffic — see
// internal/protocol's padding doc comment for the honest scope of what
// this does and doesn't defend against.
func clientCoverTrafficLoop(conn *ws.Conn) {
	for {
		wait := clientCoverMinInterval +
			time.Duration(rand.Int63n(int64(clientCoverMaxInterval-clientCoverMinInterval)))
		time.Sleep(wait)
		if err := sendEnvelope(conn, protocol.MsgCover, struct{}{}); err != nil {
			return
		}
	}
}

func sendEnvelope(conn *ws.Conn, msgType protocol.MsgType, payload interface{}) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	padded, err := protocol.EncodePadded(protocol.Envelope{Type: msgType, Payload: raw})
	if err != nil {
		return err
	}
	return conn.WriteMessage(ws.OpBinary, padded)
}

func readEnvelope(conn *ws.Conn) (*protocol.Envelope, error) {
	_, raw, err := conn.ReadMessage()
	if err != nil {
		return nil, err
	}
	return protocol.DecodePadded(raw)
}

func parsePub(b []byte) (*ecdh.PublicKey, error) {
	return ecdh.X25519().NewPublicKey(b)
}
