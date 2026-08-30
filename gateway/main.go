// Command nova-gateway is the WebSocket relay server. It is designed to be
// reached ONLY through a Tor v3 onion service (see deploy/torrc) — it
// binds to 127.0.0.1 only, never a public interface, so a Tor or firewall
// misconfiguration cannot accidentally expose it directly to the clearnet.
//
// Hardening added on top of the base protocol (see hardening.go and
// docs/SECURITY_HARDENING.md for the categorized threat writeup):
// connection-count limiting, per-session rate limiting, input validation,
// handshake/idle timeouts, panic recovery per connection, and a
// loopback-only metrics endpoint for anomaly detection.
//
// UNEXECUTED DISCLOSURE: written without a Go toolchain available in this
// environment (see KNOWN_LIMITATIONS.md) — never compiled or run. Run
// `go build ./...`, then the smoke test in deploy/DEPLOY.md, before
// trusting this with real traffic.
package main

import (
	"encoding/json"
	"log"
	"math/rand"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"nova"
	"nova/internal/protocol"
	"nova/internal/ws"
)

const (
	// listenAddr is loopback ONLY. Tor's HiddenServicePort in deploy/torrc
	// maps the .onion address to this address — nothing else should ever
	// bind a public interface to this process.
	listenAddr = "127.0.0.1:8787"

	// metricsAddr is a SEPARATE loopback-only listener, deliberately never
	// mapped by Tor's HiddenServicePort — reachable only via local access
	// or an SSH tunnel, so operational metrics don't become a second
	// externally-reachable attack surface.
	metricsAddr = "127.0.0.1:9090"

	powDifficultyBits = 18
	powTTL            = 2 * time.Minute

	coverTrafficMinInterval = 15 * time.Second
	coverTrafficMaxInterval = 45 * time.Second

	// handshakeTimeout bounds how long a connection may take to get
	// through PoW+HELLO before being dropped — defends against a
	// connection opened and then left hanging (ties up a semaphore slot
	// otherwise).
	handshakeTimeout = 20 * time.Second

	// idleTimeout bounds how long a connection may go without sending
	// ANYTHING (including its own cover-traffic frames) before being
	// dropped. Must exceed coverTrafficMaxInterval + client's own cover
	// interval with margin, or legitimate idle connections would be
	// killed. This is the concrete defense against a slow-loris-style
	// resource-exhaustion attack on long-lived WebSocket connections.
	idleTimeout = 90 * time.Second

	maxConcurrentConnections = 5000

	// Per-session token buckets. General messages get a generous budget;
	// FETCH_BUNDLE gets a much stricter one specifically because it's the
	// OPK-exhaustion attack vector (see handleEnvelope's FETCH_BUNDLE
	// case and docs/SECURITY_HARDENING.md) — repeatedly fetching a
	// victim's bundle drains their one-time-prekey pool, degrading their
	// forward secrecy for future handshakes even though the attacker
	// never completes one.
	generalBucketCapacity = 30
	generalRefillPerSec   = 5
	fetchBucketCapacity   = 5
	fetchRefillPerSec     = 0.1 // ~1 every 10s

	maxMalformedFramesPerConn = 10
	maxOfflineMessagesPerPeer = 64
	maxOfflineBytesPerPeer    = 8 * 1024 * 1024
)

// PublicBundle is what a client publishes for others to fetch. It contains
// ONLY public key material — see serverOPKPool's doc comment for why the
// same discipline applies to one-time prekeys.
type PublicBundle struct {
	PeerID             string `json:"peer_id"`
	IdentitySigPub     []byte `json:"identity_sig_pub"`
	IdentityDHPub      []byte `json:"identity_dh_pub"`
	IdentityBindingSig []byte `json:"identity_binding_sig"`
	SPKID              uint32 `json:"spk_id"`
	SPKPub             []byte `json:"spk_pub"`
	SPKSig             []byte `json:"spk_sig"`
}

type opkPub struct {
	ID  uint32
	Pub []byte
}

// serverOPKPool tracks PUBLIC one-time prekeys only, keyed by owning
// peer_id.
//
// THIS IS A DELIBERATE CORRECTION, worth stating explicitly: nova.OPKStore
// (in the crypto core) stores full OneTimePreKey values INCLUDING the
// private key, because it's a CLIENT-side structure — the key owner's own
// bookkeeping of which of its private prekeys remain unconsumed. It must
// NEVER be instantiated with real private key material inside gateway
// code; doing so would mean the server holds prekey private keys, which
// defeats end-to-end encryption's core property. This gateway only ever
// stores and hands out public bytes, exactly like it does for PublicBundle.
type serverOPKPool struct {
	mu   sync.Mutex
	pool map[string][]opkPub
}

func newServerOPKPool() *serverOPKPool {
	return &serverOPKPool{pool: make(map[string][]opkPub)}
}

func (p *serverOPKPool) count(peerID string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.pool[peerID])
}

func (p *serverOPKPool) add(peerID string, id uint32, pub []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pool[peerID] = append(p.pool[peerID], opkPub{ID: id, Pub: pub})
}

func (p *serverOPKPool) takeOne(peerID string) (opkPub, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.pool[peerID]
	if len(list) == 0 {
		return opkPub{}, false
	}
	head := list[0]
	p.pool[peerID] = list[1:]
	return head, true
}

type session struct {
	peerID string
	conn   *ws.Conn
	sendMu sync.Mutex

	generalLimiter *tokenBucket
	fetchLimiter   *tokenBucket
}

func newSession(peerID string, conn *ws.Conn) *session {
	return &session{
		peerID:         peerID,
		conn:           conn,
		generalLimiter: newTokenBucket(generalBucketCapacity, generalRefillPerSec),
		fetchLimiter:   newTokenBucket(fetchBucketCapacity, fetchRefillPerSec),
	}
}

func (s *session) sendPadded(padded []byte) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	return s.conn.WriteMessage(ws.OpBinary, padded)
}

type registry struct {
	mu       sync.RWMutex
	bundles  map[string]PublicBundle
	sessions map[string]*session
	// offline is an IN-MEMORY, per-process queue. See relayOrQueue's
	// comment: this is explicitly NOT yet wired to the already-verified
	// Redis DLQ layer (dlq/, nova/lua/dlq_write_generation.lua), so queued
	// messages are lost on gateway restart and are not safe across
	// multiple gateway processes. That wiring is the concrete next step.
	offline map[string][][]byte
}

type server struct {
	reg     *registry
	pow     *nova.PoWEngine
	opks    *serverOPKPool
	metrics *Metrics
	connSem connSemaphore
}

func newServer() (*server, error) {
	pow, err := nova.NewPoWEngine(powTTL)
	if err != nil {
		return nil, err
	}
	return &server{
		reg: &registry{
			bundles:  make(map[string]PublicBundle),
			sessions: make(map[string]*session),
			offline:  make(map[string][][]byte),
		},
		pow:     pow,
		opks:    newServerOPKPool(),
		metrics: &Metrics{},
		connSem: newConnSemaphore(maxConcurrentConnections),
	}, nil
}

func (s *server) handleWS(w http.ResponseWriter, r *http.Request) {
	// --- Cheapest possible rejection point: before even upgrading to
	// WebSocket, bound total concurrent connections. A flood of connection
	// attempts (even ones that would eventually pass PoW) cannot grow
	// goroutines/memory past this cap.
	if !s.connSem.TryAcquire() {
		atomicInc(&s.metrics.ConnectionsRejected)
		http.Error(w, "server at capacity", http.StatusServiceUnavailable)
		return
	}
	defer s.connSem.Release()

	conn, err := ws.Upgrade(w, r)
	if err != nil {
		http.Error(w, "upgrade failed", http.StatusBadRequest)
		return
	}
	defer conn.Close()

	atomicInc(&s.metrics.ConnectionsTotal)
	atomicInc(&s.metrics.ConnectionsActive)
	defer atomicDec(&s.metrics.ConnectionsActive)

	// --- Panic containment: a bug anywhere below (a malformed input this
	// review missed, a nil dereference, an index out of range) must
	// terminate ONLY this connection, never the whole process. Without
	// this recover(), any single unhandled panic in any per-connection
	// goroutine crashes the entire Go program — every other user's
	// connection along with it. This is arguably the single most
	// important line in this file from a pure availability/DoS-resistance
	// standpoint.
	defer func() {
		if r := recover(); r != nil {
			atomicInc(&s.metrics.PanicsRecovered)
			log.Printf("gateway: recovered panic in connection handler: %v", r)
		}
	}()

	if err := conn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return
	}

	// --- Step 1: PoW gate, before ANY registry mutation is allowed. This
	// is abuse-resistance (raising the cost of connection spam), not
	// authentication and not confidentiality — see pow.go's doc comment.
	challenge, err := s.pow.IssueChallenge(powDifficultyBits)
	if err != nil {
		log.Printf("gateway: pow issue failed: %v", err)
		return
	}
	atomicInc(&s.metrics.PoWIssued)
	issuedAt := time.Now()
	if err := sendEnvelope(conn, protocol.MsgPoWChallenge, challenge); err != nil {
		return
	}

	env, err := readEnvelope(conn)
	if err != nil || env.Type != protocol.MsgPoWSolution {
		return
	}
	var sol struct {
		Nonce []byte `json:"nonce"`
	}
	if err := json.Unmarshal(env.Payload, &sol); err != nil {
		return
	}
	if err := s.pow.VerifySolution(*challenge, sol.Nonce, issuedAt); err != nil {
		atomicInc(&s.metrics.PoWFailed)
		_ = sendEnvelope(conn, protocol.MsgError, map[string]string{"error": "pow verification failed"})
		return
	}
	atomicInc(&s.metrics.PoWSolved)

	// --- Step 2: HELLO — client announces an opaque peer_id. The gateway
	// does not require or check any real-world identity here; see
	// docs/METADATA_AND_ANONYMITY.md on choosing a peer_id that isn't
	// itself a correlatable identifier.
	env, err = readEnvelope(conn)
	if err != nil || env.Type != protocol.MsgHello {
		return
	}
	var hello struct {
		PeerID string `json:"peer_id"`
	}
	if err := json.Unmarshal(env.Payload, &hello); err != nil {
		return
	}
	if err := validatePeerID(hello.PeerID); err != nil {
		_ = sendEnvelope(conn, protocol.MsgError, map[string]string{"error": "invalid peer_id"})
		return
	}

	sess := newSession(hello.PeerID, conn)
	s.reg.mu.Lock()
	if _, exists := s.reg.sessions[hello.PeerID]; exists {
		s.reg.mu.Unlock()
		_ = sendEnvelope(conn, protocol.MsgError, map[string]string{"error": "peer already connected"})
		return
	}
	s.reg.sessions[hello.PeerID] = sess
	queued := s.reg.offline[hello.PeerID]
	delete(s.reg.offline, hello.PeerID)
	s.reg.mu.Unlock()
	defer func() {
		s.reg.mu.Lock()
		delete(s.reg.sessions, hello.PeerID)
		s.reg.mu.Unlock()
	}()

	for _, padded := range queued {
		if err := sess.sendPadded(padded); err != nil {
			return
		}
	}

	// Post-handshake: switch to the longer idle timeout, refreshed on
	// every successful read below.
	if err := conn.SetDeadline(time.Now().Add(idleTimeout)); err != nil {
		return
	}

	// --- Step 3: cover traffic in the server->client direction.
	stopCover := make(chan struct{})
	go s.coverTrafficLoop(sess, stopCover)
	defer close(stopCover)

	// --- Step 4: main receive loop, with malformed-frame and rate limits.
	malformedCount := 0
	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			// A real transport-level failure (closed connection, timeout,
			// protocol violation at the WS layer) — always terminal, never
			// counted against the malformed-frame tolerance below, which
			// is specifically for "we received bytes but couldn't decode
			// our own application-level envelope from them."
			return
		}

		env, decodeErr := protocol.DecodePadded(raw)
		if decodeErr != nil {
			atomicInc(&s.metrics.MalformedFrames)
			malformedCount++
			if malformedCount > maxMalformedFramesPerConn {
				log.Printf("gateway: dropping connection for peer_id=%q after %d malformed frames",
					hello.PeerID, malformedCount)
				return
			}
			continue // tolerate a bounded number of bad frames before giving up
		}

		if err := conn.SetDeadline(time.Now().Add(idleTimeout)); err != nil {
			return
		}

		if !sess.generalLimiter.Allow() {
			atomicInc(&s.metrics.RateLimitKicks)
			log.Printf("gateway: rate-limit exceeded for peer_id=%q, dropping connection", hello.PeerID)
			_ = sendEnvelope(conn, protocol.MsgError, map[string]string{"error": "rate limit exceeded"})
			return
		}

		s.handleEnvelope(sess, *env)
	}
}

func (s *server) handleEnvelope(sess *session, env protocol.Envelope) {
	fromPeerID := sess.peerID
	switch env.Type {
	case protocol.MsgCover:
		return // dummy traffic; intentionally ignored

	case protocol.MsgPublishBundle:
		var b PublicBundle
		if err := json.Unmarshal(env.Payload, &b); err != nil {
			return
		}
		b.PeerID = fromPeerID
		if err := validateBundle(b); err != nil {
			atomicInc(&s.metrics.BundlesRejected)
			_ = sendEnvelope(sess.conn, protocol.MsgError, map[string]string{"error": "invalid bundle"})
			return
		}
		s.reg.mu.Lock()
		s.reg.bundles[fromPeerID] = b
		s.reg.mu.Unlock()
		atomicInc(&s.metrics.BundlesPublished)

	case protocol.MsgPublishOPKs:
		var req struct {
			OPKs []struct {
				ID  uint32 `json:"id"`
				Pub []byte `json:"pub"`
			} `json:"opks"`
		}
		if err := json.Unmarshal(env.Payload, &req); err != nil {
			return
		}
		existing := s.opks.count(fromPeerID)
		if err := validateOPKBatch(existing, len(req.OPKs)); err != nil {
			atomicInc(&s.metrics.OPKBatchesRejected)
			_ = sendEnvelope(sess.conn, protocol.MsgError, map[string]string{"error": "opk batch rejected: too many"})
			return
		}
		for _, o := range req.OPKs {
			if len(o.Pub) != X25519PubLen {
				continue // skip malformed individual entries rather than reject the whole batch
			}
			s.opks.add(fromPeerID, o.ID, o.Pub) // public bytes only — see serverOPKPool
			atomicInc(&s.metrics.OPKsPublished)
		}

	case protocol.MsgFetchBundle:
		// Stricter, SEPARATE limiter: this is the OPK-exhaustion vector
		// (see the const block's comment on fetchBucketCapacity) — an
		// attacker who never sends a single malformed frame and stays
		// under the general rate limit could otherwise drain a victim's
		// entire OPK pool just by fetching their bundle repeatedly.
		if !sess.fetchLimiter.Allow() {
			atomicInc(&s.metrics.RateLimitKicks)
			_ = sendEnvelope(sess.conn, protocol.MsgError, map[string]string{"error": "fetch rate limit exceeded"})
			return
		}
		atomicInc(&s.metrics.FetchBundleCalls)

		var req struct {
			PeerID string `json:"peer_id"`
		}
		if err := json.Unmarshal(env.Payload, &req); err != nil {
			return
		}
		s.reg.mu.RLock()
		b, ok := s.reg.bundles[req.PeerID]
		s.reg.mu.RUnlock()
		if !ok {
			return
		}
		opk, hasOPK := s.opks.takeOne(req.PeerID)
		resp := struct {
			PublicBundle
			OPKID  *uint32 `json:"opk_id,omitempty"`
			OPKPub []byte  `json:"opk_pub,omitempty"`
		}{PublicBundle: b}
		if hasOPK {
			id := opk.ID
			resp.OPKID = &id
			resp.OPKPub = opk.Pub
		}
		s.sendToPeer(fromPeerID, protocol.MsgBundle, resp)

	case protocol.MsgX3DHInit, protocol.MsgRatchet:
		var to struct {
			ToPeerID string `json:"to_peer_id"`
		}
		if err := json.Unmarshal(env.Payload, &to); err != nil {
			return
		}
		if err := validatePeerID(to.ToPeerID); err != nil {
			return
		}
		s.relayOrQueue(to.ToPeerID, env)
	}
}

func (s *server) sendToPeer(targetPeerID string, msgType protocol.MsgType, payload interface{}) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	s.relayOrQueue(targetPeerID, protocol.Envelope{Type: msgType, Payload: raw})
}

func (s *server) relayOrQueue(targetPeerID string, env protocol.Envelope) {
	padded, err := protocol.EncodePadded(env)
	if err != nil {
		return
	}
	s.reg.mu.RLock()
	sess, online := s.reg.sessions[targetPeerID]
	s.reg.mu.RUnlock()
	if online {
		_ = sess.sendPadded(padded)
		return
	}
	// LIMITATION (see KNOWN_LIMITATIONS.md): in-memory only, lost on
	// restart, not multi-node safe. Wiring this to the verified Redis DLQ
	// layer is the concrete next step, not done here. Also unbounded per
	// peer_id today — a real deployment should cap queue depth per
	// peer_id too, to prevent one never-returning recipient's queue from
	// growing without limit; tracked alongside the DLQ wiring rather than
	// duplicating queue-management logic here first.
	s.reg.mu.Lock()
	queue := s.reg.offline[targetPeerID]
	queuedBytes := 0
	for _, item := range queue {
		queuedBytes += len(item)
	}
	if len(queue) >= maxOfflineMessagesPerPeer || queuedBytes+len(padded) > maxOfflineBytesPerPeer {
		s.reg.mu.Unlock()
		return
	}
	s.reg.offline[targetPeerID] = append(queue, padded)
	s.reg.mu.Unlock()
}

func (s *server) coverTrafficLoop(sess *session, stop <-chan struct{}) {
	for {
		wait := coverTrafficMinInterval +
			time.Duration(rand.Int63n(int64(coverTrafficMaxInterval-coverTrafficMinInterval)))
		select {
		case <-stop:
			return
		case <-time.After(wait):
			padded, err := protocol.EncodePadded(protocol.Envelope{Type: protocol.MsgCover})
			if err != nil {
				continue
			}
			if err := sess.sendPadded(padded); err != nil {
				return
			}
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

func atomicInc(p *int64) { atomic.AddInt64(p, 1) }
func atomicDec(p *int64) { atomic.AddInt64(p, -1) }

func main() {
	srv, err := newServer()
	if err != nil {
		log.Fatalf("nova-gateway: failed to start: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ws", srv.handleWS)

	// Hardened server timeouts: the default http.Server has NO timeouts
	// at all, which is a classic slow-loris vector (a client that opens a
	// connection and trickles bytes in extremely slowly ties up a
	// goroutine indefinitely). Note these apply up to the point
	// ws.Upgrade hijacks the connection; after that, gateway/main.go's own
	// conn.SetDeadline calls (handshakeTimeout/idleTimeout) take over —
	// see ws.go's SetDeadline doc comment for why that handoff is
	// necessary.
	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 * 1024,
	}

	// Separate, loopback-only metrics listener — never mapped by Tor's
	// HiddenServicePort, so it never becomes part of the externally
	// reachable attack surface. See hardening.go's Metrics doc comment.
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", srv.metrics)
	metricsSrv := &http.Server{
		Addr:              metricsAddr,
		Handler:           metricsMux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		log.Printf("nova-gateway metrics listening on %s (loopback only, not Tor-mapped)", metricsAddr)
		if err := metricsSrv.ListenAndServe(); err != nil {
			log.Printf("metrics server stopped: %v", err)
		}
	}()

	log.Printf("nova-gateway listening on %s (LOOPBACK ONLY — reach it via the Tor "+
		"hidden service in deploy/torrc; never bind this to a public interface)", listenAddr)
	if err := httpSrv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
