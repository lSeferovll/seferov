# Security Hardening — categorized by threat

Every item below points at real code (or a real, specific config
directive) added in this pass. Nothing here is a buzzword without a
mechanism behind it, and nothing claims to fully close a category — each
section ends with what's still open.

## 1. Kənar müdaxilə (unauthorized access)

| Defense | Where | What it actually does |
|---|---|---|
| Tor v3 client authorization | `deploy/torrc` | Unauthorized Tor users can't even complete a rendezvous with the service — not "access denied," genuinely unreachable. |
| Proof-of-work gate | `pow.go`, `gateway/main.go` | Raises the cost of opening a connection at all, before any registry mutation happens. |
| Identity binding + SPK signature verification | `identity.go`, `client/main.go`'s `initiateHandshake`/`receiveLoop` | Both handshake directions now verify the peer's key material is internally consistent before proceeding (this was a real gap fixed in this pass — see the earlier fix where the client checked SPK signatures but not identity binding). |
| Loopback-only binding + hardened systemd sandboxing | `gateway/main.go`'s `listenAddr`, `deploy/systemd/nova-gateway.service` | No public interface exists to intrude on in the first place; sandboxing bounds what a compromised process could then do. |

**Still open:** no directory/PKI service — TOFU pinning (`identity.go`'s
`TrustStore`) exists in the crypto core but isn't yet wired into
`client/main.go`'s persistent storage (see `KNOWN_LIMITATIONS.md`).

## 2. Sızma (data leakage)

| Defense | Where | What it actually does |
|---|---|---|
| E2EE by construction | `x3dh.go`, `ratchet.go` | Server never holds message-decryption keys. |
| Server never holds prekey private material | `gateway/main.go`'s `serverOPKPool` doc comment | A DELIBERATE correction made in this pass: the crypto core's `OPKStore` (client-side, holds private keys) must never be instantiated server-side; the gateway has its own public-key-only pool. |
| Best-effort memory zeroization | `core.go`'s `Zeroize`, called throughout `x3dh.go`/`ratchet.go` | Reduces (does not guarantee — see its own doc comment) how long secrets sit in memory. |
| No plaintext persistence anywhere in the gateway | `gateway/main.go` | The in-memory offline queue stores padded CIPHERTEXT frames, never plaintext. |

**Still open:** no independent security audit; no memory-locking
(`mlock`)/encrypted-swap guidance beyond the note in
`docs/METADATA_AND_ANONYMITY.md`.

## 3. Hücum / Kiber hücum (attacks, DoS, resource exhaustion)

This is where most of this pass's NEW work is. Concrete, specific fixes,
not general hardening advice:

| Defense | Where | Attack it addresses |
|---|---|---|
| **Panic recovery per connection** | `gateway/main.go`'s `defer recover()` in `handleWS` | Without this, ANY unhandled panic in ANY connection's goroutine crashes the entire Go process — every other user's connection along with it. This was a real, serious gap; it's arguably the single most important fix in this pass for availability. |
| **Connection semaphore** | `hardening.go`'s `connSemaphore`, `maxConcurrentConnections` | Bounds total concurrent connections so a flood of connection attempts can't grow goroutines/memory without limit; rejected BEFORE the WebSocket upgrade (cheapest point). |
| **Hardened HTTP server timeouts** | `gateway/main.go`'s `httpSrv` construction (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, `MaxHeaderBytes`) | The default `http.Server` has NO timeouts — a classic slow-loris vector (trickle bytes in slowly, tie up a goroutine forever). |
| **Post-upgrade deadlines** | `internal/ws`'s new `SetDeadline` method, `gateway/main.go`'s `handshakeTimeout`/`idleTimeout` | Once a connection is hijacked for WebSocket use, the HTTP server's own timeouts stop applying — a separate, easy-to-miss gap. A connection that completes the handshake and then goes silent (not even cover traffic) is now dropped after `idleTimeout`. |
| **Per-session rate limiting (token bucket)** | `hardening.go`'s `tokenBucket`, applied in `handleWS`'s main loop | PoW limits opening a connection; nothing previously limited what an already-open connection could send afterward — a single connection could flood the relay at wire speed. |
| **Malformed-frame tolerance + kick threshold** | `gateway/main.go`'s `malformedCount`/`maxMalformedFramesPerConn` | Bounds how much a fuzzing/probing client can make the server work parsing garbage before being disconnected (forcing a costly new Tor circuit + new PoW to try again). |
| **Input size/format validation at the boundary** | `hardening.go`'s `validatePeerID`, `validateBundle`, `validateOPKBatch` | A well-formed-but-adversarial small frame (wrong-length "public key", empty peer_id) could otherwise panic deep inside `crypto/ecdh`/`ed25519` on a DIFFERENT user's connection later, when they fetch the malformed data — turning one bad actor's input into a crash affecting an unrelated victim. |
| Tor's own onion-service PoW (proposal 327) | `deploy/torrc`'s `HiddenServicePoWDefensesEnabled` section | Defense-in-depth ABOVE the application-level PoW, against introduction-point flooding — a different layer than `pow.go` sees at all. |

**Still open:** no load testing of any of this under real concurrent
traffic (see `KNOWN_LIMITATIONS.md`); no distributed-deployment DoS
considerations (a single gateway process is still a single point of
resource exhaustion even with all the above).

## 4. Bot / avtomatlaşdırılmış sui-istifadə (automated abuse)

| Defense | Where |
|---|---|
| PoW cost per connection | `pow.go` — makes mass automated connection attempts computationally expensive, and (per the earlier design fix) is client-solvable without needing the server's secret, so it's a real cost, not a broken puzzle. |
| Tor client auth | Bots without the private key can't even reach the service. |
| Per-session rate limiting | Bounds what an already-connected bot can do per unit time even after passing PoW. |
| No IP-based limiting attempted | Deliberately — under Tor, IP-based limiting is both impossible (no real IP visible) and would be the wrong tool even if it were; every defense above is IP-independent by design. |

**Still open:** no CAPTCHA-equivalent or behavioral bot-detection layer;
PoW difficulty is a fixed constant (`powDifficultyBits = 18`), not
adaptive to current load — a real deployment might want to raise
difficulty automatically as `ConnectionsActive` approaches
`maxConcurrentConnections`, which isn't implemented.

## 5. Məlumat toplama (data harvesting / enumeration)

| Defense | Where | What it addresses |
|---|---|---|
| No user-enumeration endpoint | `gateway/main.go`'s protocol | `FETCH_BUNDLE` requires already knowing the exact `peer_id` — there is no "list all users" call. |
| **OPK-exhaustion-attack-specific rate limiting** | `hardening.go`'s `fetchBucketCapacity`/`fetchRefillPerSec`, applied separately from the general limiter in `handleEnvelope`'s `MsgFetchBundle` case | This is a specific, named, real attack against X3DH-style designs: repeatedly fetching a victim's bundle drains their one-time-prekey pool (degrading their forward secrecy for future handshakes) even if the attacker never completes a single handshake. A generic rate limiter alone wouldn't specifically catch "many fetches, no messages" — this one does, with a much stricter budget than ordinary messaging traffic. |
| Opaque `peer_id`, no real-identity requirement | Throughout | Nothing to harvest that maps to a real person, by design. |
| Aggregate-only metrics | `hardening.go`'s `Metrics` | No peer_id, content, or IP in anything exposed on `/metrics` — an operator (or anyone who somehow reached the loopback-only metrics port) gets counts, not who-did-what. |

**Still open:** the in-memory bundle/OPK registry itself has no
per-peer-id storage cap or expiry — a very large number of distinct
`peer_id`s publishing bundles could still grow server memory over time;
not addressed in this pass.

## 6. What this pass deliberately did NOT try to add

Consistent with every prior pass in this project: no WAF, no ML-based
anomaly detection, no IP reputation (meaningless under Tor anyway), no
CAPTCHA. Each would add real complexity and its own attack surface/false-
positive risk, and none was small enough to implement AND reason about
carefully in this pass — see `README.md`'s "Building on this" for what's
next, in size-ordered increments.
