# Nova

A secure-messaging system, merged here from two layers that were developed
separately and now live in one repository:

1. **Crypto core** (`*.go` at repo root, `stream.mjs`) — identity keys,
   X3DH key agreement, a Double Ratchet, a client-solvable proof-of-work
   challenge engine, and a JS reorder/stream engine for the client side.
2. **Coordination layer** (`dlq/`, `nova/lua/`, `nova/dlq.py`, `infra/`) —
   a Redis-backed dead-letter-queue / exactly-once-creation state machine
   (CLAIM → RENEW → COMMIT_CREATE / BIND_EXISTING, with generation
   fencing) intended to sit behind the gateway as the durable coordination
   substrate, plus the cluster deployment scaffolding for it.
3. **Gateway, client, and Tor deployment layer** (`gateway/`, `client/`,
   `internal/ws`, `internal/protocol`, `internal/torsocks`, `deploy/`) —
   a hand-rolled WebSocket relay server and CLI client tying the crypto
   core together into an actually-connectable system, reachable ONLY
   through a Tor v3 onion service (no clearnet/CDN fallback, by design —
   see `docs/METADATA_AND_ANONYMITY.md`), with fixed-size message padding
   and bidirectional cover traffic as concrete (not aspirational)
   traffic-analysis mitigations.

**Status: hardened audit-candidate, not production-ready, not "flawless."** See
`KNOWN_LIMITATIONS.md` for the full, itemized gap list and — importantly —
a table of exactly what was and wasn't actually executed while building
this, with real pass/fail results rather than descriptions. See
`BASELINE_VERIFICATION.md` for a second, independent verification pass
run with a real Go toolchain (`go1.25.5`) that found and fixed a genuine
compile error and several real WebSocket-layer bugs — read both before
deploying anything here.

## Why this isn't a single unified "production" claim

Two honest constraints shaped everything in this repo:

- **The original source was authored with limited tooling; this hardened review was later run in an isolated environment with Go available. Redis runtime, Docker daemon, Tor, and the formal prover binaries remain environment-dependent and were not used to certify production behavior.** Wherever a real
  interpreter could be built from what was already on disk (Lua, via a
  minimal hand-written harness against the system's `liblua5.4.so.0`;
  Node, which was present), it was used and the real output is what's
  reported. Wherever one couldn't be obtained, that's stated plainly
  rather than glossed over.
- **"Maximum anonymity / maximum encryption / minimum metadata" is not an
  engineering specification** — see `docs/METADATA_AND_ANONYMITY.md` for
  why, and specifically for the real tension between fronting a Tor
  `.onion` service with a centralized CDN like Cloudflare (they pull in
  opposite directions on anonymity, and should be run as two separate
  ingress paths with two different guarantees, not blended into one).

## Layout

```
nova/
├── BASELINE_VERIFICATION.md
│   └── an independent verification pass run with a REAL Go toolchain
│       (go1.25.5) — found and fixed a real compile error plus several
│       real bugs; see "Round 2" in KNOWN_LIMITATIONS.md for the summary
├── core.go, identity.go, hkdf.go, prekeys.go, x3dh.go, ratchet.go, pow.go
│   └── the crypto core; see each file's header comment for what it does
│       and doesn't guarantee
├── *_test.go, fuzz_test.go
│   └── real, executable Go tests — the root `nova` package's tests have
│       now been run for real (BASELINE_VERIFICATION.md: `ok nova 1.081s`
│       under `-race`); run `go test -race -v ./...` yourself to confirm
├── stream.mjs, stream.test.mjs
│   └── the JS reorder/stream engine and its test suite — ACTUALLY RUN
│       (`node stream.test.mjs`, 9/9 passing)
├── internal/ws/ws.go, internal/ws/ws_test.go
│   └── hand-rolled RFC 6455 WebSocket framing (zero deps), hardened in
│       round 2 (RSV/opcode/control-frame validation, overflow-safe
│       length parsing, concurrent-write mutex) with real unit tests
├── internal/protocol/protocol.go, internal/protocol/protocol_test.go
│   └── message envelopes + fixed-size padding, now with bucket-length
│       validation on unpad and real round-trip tests
├── internal/torsocks/torsocks.go
│   └── hand-rolled SOCKS5 CONNECT client, for reaching .onion addresses
│       through Tor without a third-party dependency
├── gateway/main.go, gateway/hardening.go
│   └── the WebSocket relay server: PoW gate, bundle/OPK registry,
│       online relay + bounded in-memory offline queue, cover traffic,
│       duplicate-HELLO rejection; loopback-only
├── gateway/hardening_test.go, gateway/integration_test.go
│   └── real unit tests for input validation, and a genuine end-to-end
│       test that drives the actual handleWS handler over a real
│       WebSocket connection through a full PoW+HELLO+relay cycle
├── client/main.go
│   └── minimal CLI client: dials through Tor, does the full PoW → HELLO
│       → publish bundle/OPKs → X3DH → Double Ratchet messaging flow,
│       with identity-binding AND signed-prekey verification on both
│       the initiator and responder side (the missing struct field
│       found by BASELINE_VERIFICATION.md is fixed)
├── formal/nova_v1_5_3.pv, formal/nova_v1_5_3.spthy
│   └── ProVerif/Tamarin models — written with real process/rule
│       definitions (not vacuous), never executed (no binaries available
│       in any session so far) — run them before trusting the lemmas
├── scripts/model_sync_guard.go
│   └── structural (order-only) check that Go/ProVerif/Tamarin agree on
│       DH-term order — a real logic bug here (comparing the OPK-inclusive
│       4-term Go path against the 3-term formal-model path for exact
│       equality, which could never pass) was found and fixed in round 2
├── dlq/
│   ├── dlq_model.py, test_dlq_model.py   — pure-Python reference model
│   │   of the DLQ state machine, ACTUALLY RUN (15/15 passing)
│   └── redis_mock.lua, test_dlq_lua.lua  — a minimal Redis-command mock
│       used to ACTUALLY EXECUTE the real Lua script below (10/10 passing)
├── nova/lua/dlq_write_generation.lua
│   └── the real Redis Lua script, mirroring dlq_model.py's verified
│       logic; loaded and run via test_dlq_lua.lua above
├── nova/dlq.py
│   └── async Python wrapper (EVALSHA/NOSCRIPT, OUTCOME_UNKNOWN,
│       heartbeat) — compiles, never run against real Redis
├── infra/docker-compose.yml, infra/cluster-init.sh
│   └── 6-node Redis Cluster lab skeleton — config-validated
│       (`docker compose config`) but never actually run (Docker daemon
│       unreachable in both sessions so far)
├── docs/METADATA_AND_ANONYMITY.md
│   └── honest treatment of the anonymity/metadata request, including the
│       Tor+Cloudflare tension above, and section 4's list of concrete
│       mitigations actually implemented in gateway/client/deploy below
├── docs/SECURITY_HARDENING.md
│   └── attack-surface hardening (panic recovery, rate limiting, input
│       validation, connection/timeout limits, OPK-exhaustion defense),
│       categorized by threat: unauthorized access, data leakage, DoS/
│       cyberattack, bot abuse, data harvesting
├── deploy/torrc, deploy/systemd/nova-gateway.service, deploy/DEPLOY.md
│   └── real Tor v3 onion service config (with optional client-auth
│       stealth mode), a hardened systemd unit, and a step-by-step
│       deployment guide
└── KNOWN_LIMITATIONS.md
    └── the full gap list and verification table — read this first
```

## Building on this

The next honest increments, roughly in order:

1. **Re-verify the fixes.** `go build ./... && go vet ./... && gofmt -l .
   && go test -race ./...` has already found and fixed a real compile
   error, several real WebSocket-layer bugs, and a real bug in
   `scripts/model_sync_guard.go` once — see `BASELINE_VERIFICATION.md`
   and the "Round 2" section of `KNOWN_LIMITATIONS.md`. Re-run all of
   these against this merged version to confirm the fixes hold and
   `gofmt -l .` now reports nothing.
2. Get a real Redis instance and Lua interpreter into the same
   environment as a real Go toolchain (no session so far has had both at
   once) and run `dlq/test_dlq_lua.lua`'s scenarios as real `EVALSHA`
   calls against real Redis, then attempt `infra/docker-compose.yml` for
   real (Docker CLI was present but the daemon wasn't reachable in the
   `BASELINE_VERIFICATION.md` environment).
3. Stand up the Tor hidden service and confirm two `nova-client`
   instances can actually exchange a message end to end over Tor
   (`gateway/integration_test.go` already proves the WebSocket+PoW+relay
   path works locally, loopback-only; Tor itself is the remaining
   untested hop — `deploy/DEPLOY.md` steps 2–5).
4. Wire `gateway/main.go`'s in-memory offline-message queue to the
   already-verified Redis DLQ layer (`dlq/`, `nova/lua/`) for durable,
   dedup-safe, multi-node-safe offline delivery — this needs a Go Redis
   client added and tested against a real Redis instance.
5. Add persistent client-side identity + `TrustStore` storage across
   restarts, and per-conversation SOCKS stream isolation (see
   `KNOWN_LIMITATIONS.md`'s gateway/client section).
6. `proverif formal/nova_v1_5_3.pv` and
   `tamarin-prover formal/nova_v1_5_3.spthy --prove` — first real run of
   the formal models.
7. Once Gate 1 (local Redis) and Gate 2 (6-node cluster, via step 2
   above) produce real logs: Gate 3 (100-worker stress) and the
   failure-injection suite (SIGKILL, restart, forced failover, AOF,
   NOSCRIPT under load).
8. WebAuthn admin plane and file relay — deliberately not attempted in
   this pass either, same reasoning as always: each sized so it can
   actually be tested before being called done.
