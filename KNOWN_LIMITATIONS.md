# Known Limitations — read this before calling anything here "production-ready"

This file consolidates every open gap across both layers of this
repository: the `nova` Go crypto core (identity/X3DH/ratchet/PoW/stream)
and the merged DLQ/infra layer (Redis Lua state machine, Python async
wrapper, cluster/deployment scaffolding). Nothing below is hidden in code
comments only — if it matters, it's here too.

## What has actually been verified in this environment, and how

| Component | Verified how | Result |
|---|---|---|
| `stream.mjs` | `node --check` (real ESM parse) + `stream.test.mjs` (9 real functional tests, actually run) | 9/9 passed |
| `dlq/dlq_model.py` | executed directly, 15 real assertions incl. a real 100-thread race | 15/15 passed |
| `nova/lua/dlq_write_generation.lua` | loaded and **executed** via a hand-built Lua 5.4 C harness (no `lua` binary was installed; compiled one against the system `liblua5.4.so.0` with hand-written prototypes, since dev headers weren't installed either) against `dlq/redis_mock.lua`, 10 real scenarios | 10/10 passed |
| `nova/dlq.py` | `python3 -m py_compile` only | compiles; **not functionally tested** — no `redis`/`fakeredis` installable (no network) |
| `infra/cluster-init.sh` | `sh -n` syntax check only | syntax OK; **never run against real Docker** |
| `infra/docker-compose.yml` | manual review only | **never run** |
| Go files (`core.go`, `identity.go`, `x3dh.go`, `ratchet.go`, `pow.go`, `prekeys.go`, `hkdf.go`, `gateway/main.go`, `gateway/hardening.go`, `client/main.go`, `internal/ws/ws.go`, `internal/protocol/protocol.go`, `internal/torsocks/torsocks.go`, and all `_test.go`/`fuzz_test.go`) | manual review + a heuristic Python script checking balanced braces/parens/brackets, that every import alias is referenced, and that no top-level symbol is declared twice across files in the same package (rerun similar checks yourself if useful — not committed to the repo, ad-hoc) | **no Go toolchain available — `apt-get install golang-go` returned `403 Forbidden`, confirming no network either — never compiled, never run** |
| `formal/nova_v1_5_3.pv` (ProVerif) | manual review only | **no `proverif` binary available — never parsed, never run** |
| `formal/nova_v1_5_3.spthy` (Tamarin) | manual review only | **no `tamarin-prover` binary available — never parsed, never run** |

The pattern above is deliberate: wherever a real interpreter/compiler
could be obtained or built from what was already on disk, it was used, and
the result is a real pass/fail, not a description. Wherever one couldn't
be obtained, that is stated plainly rather than implied to be equivalent.

## Crypto core (`nova` Go package)

- **Not independently audited.** Nothing here should be treated as
  audited cryptography until a qualified third party has reviewed it.
- **Distributed OPK store unsolved.** `OPKStore` is safe within one
  process; horizontal scaling across nodes requires a distributed atomic
  primitive (Redis `SETNX`/Lua, a SQL transaction, or etcd CAS) or
  consistent-hash pinning of OPK ownership to one node. Not implemented.
- **Identity authenticity is TOFU-only.** `TrustStore` pins keys on first
  use; it does not verify real-world identity. No directory service / PKI
  is implemented.
- **Formal models are unexecuted** (see table above). They were written
  with real DH computation and event correspondence (not vacuous, unlike
  the version audited earlier), and hand-verified for internal consistency
  against the Diffie-Hellman commutativity equation, but "hand-verified"
  is not "tool-verified." Run them for real before trusting the security
  lemmas.
- **Double Ratchet gaps:** no header encryption, no session
  serialization/persistence format, no multi-device fan-out.
- **PoW cleanup is amortized full-scan**, not a priority-queue/timing
  wheel; bounded by `maxOutstandingChallenges` but still O(n) when it runs.
- **`Zeroize` is best-effort**, limited by Go's GC/compiler/copy
  semantics — not a cryptographic erasure guarantee.
- **`model_sync_guard.go` is structural, not semantic** — it checks
  DH-term *order* matches across Go/ProVerif/Tamarin, not endianness,
  HKDF salt/info construction, or AAD contents.

## DLQ / coordination layer

- **The Lua script's real-execution test (10 scenarios) covers I-16/I-17
  fencing and index integrity paths, not everything in the acceptance
  matrix.** It does not, and cannot without a real Redis, cover: Cluster
  routing (CROSSSLOT/MOVED), AOF durability across restarts, replica
  promotion/forced failover, real TTL-based expiry (the mock's
  `force_expire` simulates this manually), or real network partition
  behavior.
- **`dlq_model.py` and `dlq_write_generation.lua` differ in one
  documented way:** the Python model lets the caller choose `entry_id` up
  front; the real Lua script (correctly) lets Redis's `XADD *` assign the
  real stream ID and only indexes against that. This is called out in the
  Lua file's comments — don't assume the two are line-for-line identical,
  only behaviorally equivalent for the fencing/integrity checks.
- **`nova/dlq.py` (the async Python wrapper) has never run against a real
  Redis connection.** Its NOSCRIPT-retry-only-on-NOSCRIPT logic and
  OUTCOME_UNKNOWN classification follow the architecture doc's stated
  rules, but "follows the stated design" is not "tested."
- **The entire Gate 1 → Gate 3 → failure-injection test suite the
  architecture document specifies (SIGKILL barriers, forced failover,
  NOSCRIPT-under-load, AOF-restart reconciliation, 100-worker full
  lifecycle against real Redis) remains PENDING EMPIRICAL EXECUTION.**
  This document's own source material says so explicitly, and nothing in
  this session changes that — only the state-machine logic underneath it
  has been strengthened and verified at the level described above.

## Infra / deployment

- `infra/docker-compose.yml` and `infra/cluster-init.sh` are a starting
  skeleton, never run.
- **No WebAuthn/passkey admin implementation exists yet** — only
  referenced in the architecture description. Out of scope for this pass;
  flagged rather than faked.
- **No file-relay, SSRF-safe URL-preview fetcher, or WebSocket gateway
  server implementation exists yet.** Same reasoning: writing hundreds of
  lines of unexecuted networking/security-sensitive code in one pass, with
  no way to test any of it here, would reproduce the exact
  "impressive-looking but unverified" failure mode this whole project has
  been correcting. These are the natural next increments, each one sized
  so it can actually be tested before being called done.
- **Tor `.onion` + Cloudflare tension is real and unresolved by
  configuration alone** — see `docs/METADATA_AND_ANONYMITY.md`. Running a
  hidden service behind a centralized CDN/WAF does not give Tor's
  anonymity property; treat them as two separate ingress paths with two
  different guarantees, not one combined "maximum" setup.
- **Traffic-analysis / timing metadata is not addressed** by anything in
  this repository. Content confidentiality (E2EE) and network-location
  anonymity (Tor) do not by themselves hide who-talks-to-whom-when-and-how-much.
  Padding/cover-traffic/batching would be needed and none is implemented.

## Gateway / client / Tor deployment layer (new in this pass)

- **Never compiled** (see verification table) — a hand-rolled WebSocket
  implementation (`internal/ws`) and hand-rolled SOCKS5 client
  (`internal/torsocks`) are exactly the kind of code most likely to have a
  subtle bug that only a real compiler + real integration test would
  catch (an off-by-one in frame length parsing, a masking bug, etc.).
  **Do not deploy this without first running `go build ./... && go vet
  ./... && go test -race ./...` for real and fixing whatever surfaces.**
- **WebSocket fragmentation is unsupported by design** (`internal/ws`
  rejects any frame with FIN=0). This is fine for this project's own
  padded, bucketed messages (which are always sent as single frames) but
  would break interop with a generic WebSocket client sending fragmented
  messages.
- **Offline message queueing is in-memory only** in `gateway/main.go`
  (`registry.offline`) — lost on gateway restart, not safe across
  multiple gateway processes, and (new observation) has no per-peer_id
  depth cap or expiry — see `docs/SECURITY_HARDENING.md` section 5.
  Wiring this to the already-verified Redis DLQ layer (`dlq/`,
  `nova/lua/dlq_write_generation.lua`) is the concrete next step.
- **No persistent client-side state.** `client/main.go` generates a fresh
  identity every run and never persists a `TrustStore` pinning — a real
  app needs both (identity persisted to disk, encrypted at rest; trust
  pins checked and enforced across runs) before "first contact" security
  properties mean anything across multiple sessions.
- **SOCKS5 auth is no-auth** in `internal/torsocks` — per-conversation
  stream isolation via distinct SOCKS credentials (recommended in
  `deploy/DEPLOY.md`) is not yet wired up in the client itself.
- **Traffic-analysis mitigations are partial, not complete** — fixed-size
  padding buckets and bidirectional cover traffic raise the cost of
  casual analysis; they do not defeat a global passive adversary doing
  long-term statistical flow correlation. See
  `docs/METADATA_AND_ANONYMITY.md` section 4 for the itemized, honest
  scope.
- **No load testing, no concurrent-connection stress testing** of the
  gateway's registry/session maps, connection semaphore, or rate limiters
  under real concurrent load — every piece in `hardening.go` and the
  hardened sections of `gateway/main.go` is written to be correct but,
  like everything else in this list, unexecuted.
- **PoW difficulty is a fixed constant, not load-adaptive** — see
  `docs/SECURITY_HARDENING.md` section 4. A real deployment might want to
  raise `powDifficultyBits` automatically as connection load increases;
  not implemented.
- **The bundle/OPK registry has no total-memory cap or per-entry expiry**
  — a large number of distinct `peer_id`s publishing bundles could grow
  server memory over time even with the new per-batch/per-peer OPK caps
  (`MaxOPKsPerBatch`, `MaxOPKPoolPerPeer`) in place. Not addressed in this
  pass.
- **Tor's onion-service PoW directives in `deploy/torrc`
  (`HiddenServicePoWDefensesEnabled` etc.) are unverified against a real
  Tor installation** — the exact directive names/syntax should be checked
  against your installed Tor version's `torrc(5)` man page before relying
  on them; this could not be confirmed live.

## Round 2: real Go-toolchain verification (see `BASELINE_VERIFICATION.md`)

An independent verification pass was later run in an environment that
actually had a Go toolchain (`go1.25.5`), Docker CLI, and Node/Python —
the first time this codebase was checked with real Go tooling rather than
the heuristic brace/import scripts used above. The full, unedited report
is preserved as `BASELINE_VERIFICATION.md` in this repository. Headline
results, condensed:

**Confirmed and fixed in this round:**
- **`client/main.go` did not compile.** `b.IdentityBindingSig` was used at
  the call site but never declared on the anonymous struct decoding the
  fetched bundle — a real, compiler-confirmed bug from the identity-
  binding fix made in an earlier pass, undetected until a real `go build`
  ran. Fixed: the field is now declared.
- **`gofmt -l .` flagged `client/main.go`, `pow.go`, `prekeys.go`** for
  column-alignment drift (introduced by hand-editing struct/const blocks
  without a real `gofmt` available to re-align them). Fixed in the
  flagged spots; run `gofmt -l .` yourself and fix anything this pass
  still missed — hand-approximating `gofmt`'s tabwriter output is
  error-prone by nature, which is exactly what caused the original drift.
- **A real WebSocket protocol-compliance gap**: `internal/ws` didn't
  validate `Sec-WebSocket-Version`, didn't validate the `Sec-WebSocket-Key`
  was an actual 16-byte value, didn't reject reserved RSV bits or unknown
  opcodes, and didn't enforce RFC 6455's control-frame constraints
  (FIN=1, payload ≤125 bytes). Also: the 64-bit extended-length path cast
  directly to `int64`, so a length with the top bit set could wrap to a
  negative number and bypass the `MaxFramePayload` check entirely before
  `make([]byte, payloadLen)` — a real, exploitable-looking bug, now fixed
  by rejecting any length with `ext[0]&0x80 != 0` before ever converting
  it. Also added a `sync.Mutex` around frame writes: `gateway/main.go`
  could reach `conn.WriteMessage` from two goroutines concurrently (the
  per-connection cover-traffic loop and the main handler both write to
  the same `*ws.Conn`), which could interleave bytes from two concurrent
  writes into one corrupted frame stream — the mutex closes that gap
  inside `ws.Conn` itself rather than relying on every caller to
  coordinate correctly.
- **`scripts/model_sync_guard.go` had a real logic bug that would have
  made it fail unconditionally.** Its extraction regex matched
  `canonicalTranscript(LabelX3DHMaster, dh1, dh2, dh3, dh4)` (the
  OPK-inclusive branch, which appears first in `x3dh.go`) against the
  formal models' 3-term `dh1, dh2, dh3` (no OPK branch modeled) and
  compared them for exact equality — a length mismatch every time,
  regardless of whether the DH terms were actually consistent. Fixed by
  tightening the extraction regex and comparing the common modeled
  prefix rather than full equality; verified by reproducing the exact
  match/compare logic in Python against the real files (shown in this
  conversation) before trusting the Go fix.
- **The offline-message queue had no depth/byte cap per peer_id** — flagged
  as an open gap in the previous round of this file; now bounded by
  `maxOfflineMessagesPerPeer` / `maxOfflineBytesPerPeer` in `gateway/main.go`.
- **Duplicate `HELLO` for the same `peer_id` was previously allowed**,
  silently replacing the existing session. Now rejected with an explicit
  error, closing a footgun where two connections claiming the same
  identity could stomp on each other.
- **Real Go test coverage was added** for packages that previously had
  compile-only coverage: `internal/ws/ws_test.go` (frame-parsing edge
  cases, matching the fixes above — reproduced and confirmed correct via
  a bit-level Python simulation in this conversation, since no Go
  toolchain was available on this side either), `internal/protocol/protocol_test.go`
  (padding round-trip, bucket-length validation), `gateway/hardening_test.go`
  (input validation), and — most valuably —
  `gateway/integration_test.go`, a genuine end-to-end test that spins up
  the real `handleWS` HTTP handler, connects with the real `ws.DialClient`,
  solves a real PoW challenge, completes real HELLO handshakes for two
  peers, and confirms a `RATCHET_MSG` envelope sent by one is actually
  relayed to the other over a real (loopback) WebSocket connection.

**Still confirmed NOT verified** (per `BASELINE_VERIFICATION.md`, and
consistent with everything above): the Redis Lua script was not run
against a real `lua`/`luajit` binary or real Redis in that environment
(no Lua interpreter was installed there — this repository's own
`dlq/test_dlq_lua.lua` execution, shown earlier in this conversation, used
a hand-built Lua 5.4 harness that existed only in a different session and
is not part of what `BASELINE_VERIFICATION.md` checked); the Docker
daemon was unreachable, so `infra/docker-compose.yml` was only
config-validated, never actually run; ProVerif and Tamarin remain
unexecuted; no real Redis/acceptance/failure-injection suite exists yet.
**Two independent verification passes, in two different environments,
now agree on the same bottom line: the crypto core and DLQ reference
model check out; the Redis Cluster, Docker runtime, formal models, and
full end-to-end transport path remain unverified.**

## The one rule that applies to all of the above

Per the architecture document's own stated principle, repeated here
because it is the correct one: **"Log yoxdursa → PASS yoxdur"** — no log,
no pass. Every row in the verification table above either has a log (shown
in this conversation) or is explicitly marked unexecuted. Don't let any
future edit to this repository claim a component works without adding a
row to that table backed by something that was actually run.
