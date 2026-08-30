// hardening.go — defensive measures against external intrusion, abuse,
// bots, resource-exhaustion attacks, and quiet data-harvesting, layered on
// top of the base protocol in main.go. See docs/SECURITY_HARDENING.md for
// the categorized threat-model writeup this file implements.
//
// UNEXECUTED DISCLOSURE: same as the rest of this package — written
// without a Go toolchain available, never compiled or run. See
// KNOWN_LIMITATIONS.md.
package main

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// --- Input validation bounds -------------------------------------------------
//
// The transport layer (internal/ws, internal/protocol) already bounds
// total frame size to 128KB, but a well-formed SMALL frame can still carry
// adversarial field values: an empty peer_id, a wrong-length "public key"
// that would panic deep inside crypto/ecdh, or an OPK batch of thousands
// of entries comfortably under the 128KB limit. Validate at the boundary
// rather than trusting every downstream function to fail safely.
const (
	MaxPeerIDLen      = 128
	MaxOPKsPerBatch   = 50  // accepted per single PUBLISH_OPKS call
	MaxOPKPoolPerPeer = 200 // total unclaimed OPKs the server will hold per peer_id

	Ed25519PubLen = 32
	Ed25519SigLen = 64
	X25519PubLen  = 32
)

var (
	ErrPeerIDInvalid  = errors.New("gateway: invalid peer_id")
	ErrBundleInvalid  = errors.New("gateway: invalid bundle field size")
	ErrOPKBatchTooBig = errors.New("gateway: too many OPKs in one batch")
)

// validatePeerID rejects empty, oversized, or non-printable-ASCII
// peer_ids. This is NOT injection-sanitization (peer_id is never
// interpolated into a shell command, SQL query, or HTML template anywhere
// in this codebase) — it's about preventing control characters or unusual
// Unicode from producing visually-confusable identifiers, or ending up
// unexpectedly in a log/metrics line.
func validatePeerID(id string) error {
	if id == "" || len(id) > MaxPeerIDLen {
		return ErrPeerIDInvalid
	}
	for _, r := range id {
		if r < 0x20 || r > 0x7E {
			return ErrPeerIDInvalid
		}
	}
	return nil
}

// validateBundle checks every key/signature field is EXACTLY the length
// the underlying primitive requires, before the bundle is stored or
// handed to another user. Without this, a malformed bundle stored today
// could cause a panic inside crypto/ecdh.NewPublicKey or ed25519.Verify on
// a DIFFERENT user's connection later, when they fetch it — turning one
// bad actor's malformed input into a crash affecting an unrelated victim.
func validateBundle(b PublicBundle) error {
	switch {
	case len(b.IdentitySigPub) != Ed25519PubLen,
		len(b.IdentityDHPub) != X25519PubLen,
		len(b.IdentityBindingSig) != Ed25519SigLen,
		len(b.SPKPub) != X25519PubLen,
		len(b.SPKSig) != Ed25519SigLen:
		return ErrBundleInvalid
	}
	return nil
}

// validateOPKBatch enforces the per-call and per-peer pool caps. existing
// is the count already held for this peer_id before this batch.
func validateOPKBatch(existing, incoming int) error {
	if incoming > MaxOPKsPerBatch {
		return ErrOPKBatchTooBig
	}
	if existing+incoming > MaxOPKPoolPerPeer {
		return ErrOPKBatchTooBig
	}
	return nil
}

// --- Per-session rate limiting -----------------------------------------------
//
// Proof-of-work (pow.go) raises the cost of OPENING a connection. It does
// nothing to limit what an already-open, already-verified connection sends
// afterward — without this, a single connection could flood the relay/
// queue/registry at wire speed once past the PoW gate.
type tokenBucket struct {
	mu           sync.Mutex
	tokens       float64
	capacity     float64
	refillPerSec float64
	last         time.Time
}

func newTokenBucket(capacity, refillPerSec float64) *tokenBucket {
	return &tokenBucket{tokens: capacity, capacity: capacity, refillPerSec: refillPerSec, last: time.Now()}
}

// Allow reports whether one unit of work may proceed now, consuming a
// token if so. Safe for concurrent use.
func (b *tokenBucket) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * b.refillPerSec
	if b.tokens > b.capacity {
		b.tokens = b.capacity
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// --- Metrics: anomaly/intrusion signal WITHOUT content or identity logging --
//
// Every counter here is an aggregate number — no peer_id, no message
// content, no IP (this design never has an IP to log in the first place).
// A spike in MalformedFrames or a rising PoWFailed/PoWIssued ratio is a
// signal worth an operator's attention (probing, fuzzing, or a broken
// client); that is the entire intended use. This is exposed on a SEPARATE,
// loopback-only listener (see main.go's metricsAddr) that Tor never maps
// to the .onion address — reachable only via SSH tunnel/local access, by
// design, so metrics themselves don't become a second attack surface.
type Metrics struct {
	ConnectionsTotal    int64
	ConnectionsActive   int64
	ConnectionsRejected int64
	PoWIssued           int64
	PoWFailed           int64
	PoWSolved           int64
	MalformedFrames     int64
	RateLimitKicks      int64
	BundlesPublished    int64
	BundlesRejected     int64
	OPKsPublished       int64
	OPKBatchesRejected  int64
	FetchBundleCalls    int64
	PanicsRecovered     int64
}

func (m *Metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	rows := []struct {
		name string
		val  *int64
	}{
		{"nova_connections_total", &m.ConnectionsTotal},
		{"nova_connections_active", &m.ConnectionsActive},
		{"nova_connections_rejected_total", &m.ConnectionsRejected},
		{"nova_pow_issued_total", &m.PoWIssued},
		{"nova_pow_failed_total", &m.PoWFailed},
		{"nova_pow_solved_total", &m.PoWSolved},
		{"nova_malformed_frames_total", &m.MalformedFrames},
		{"nova_rate_limit_kicks_total", &m.RateLimitKicks},
		{"nova_bundles_published_total", &m.BundlesPublished},
		{"nova_bundles_rejected_total", &m.BundlesRejected},
		{"nova_opks_published_total", &m.OPKsPublished},
		{"nova_opk_batches_rejected_total", &m.OPKBatchesRejected},
		{"nova_fetch_bundle_calls_total", &m.FetchBundleCalls},
		{"nova_panics_recovered_total", &m.PanicsRecovered},
	}
	for _, row := range rows {
		fmt.Fprintf(w, "%s %d\n", row.name, atomic.LoadInt64(row.val))
	}
}

// connSemaphore bounds total concurrent WebSocket connections, so an
// aggregate flood (many cheap connection attempts, e.g. from a botnet each
// paying the PoW cost once) can't grow goroutines/memory without limit.
// Rejection happens BEFORE the WebSocket upgrade — cheapest possible point
// to say no.
type connSemaphore chan struct{}

func newConnSemaphore(max int) connSemaphore {
	return make(connSemaphore, max)
}

func (s connSemaphore) TryAcquire() bool {
	select {
	case s <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s connSemaphore) Release() {
	<-s
}
