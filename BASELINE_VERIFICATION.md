# Nova Baseline Verification

**Date:** 2026-08-29
**Baseline archive:** `attached_assets/nova-v1.5.3-2_1788002681819.zip`
**Extracted baseline:** `nova-baseline/`

## Scope and preservation

- The uploaded ZIP was treated as the immutable baseline.
- The archive passed `unzip -tq`.
- SHA-256 before extraction:
  `325eb8664e4f70544f67544309cbec0ee00b8a71488c96b9595c85baea356d25`
- SHA-256 after extraction:
  `325eb8664e4f70544f67544309cbec0ee00b8a71488c96b9595c85baea356d25`
- The archive was not modified.
- The archive was extracted into the new directory `nova-baseline/`.
- No source files, cryptographic algorithms, gateway architecture, or Redis wiring were changed.
- The extracted baseline contains 37 files and 194,922 bytes of file content.

## Environment and tool versions

| Tool / capability | Result |
|---|---|
| OS / architecture | `linux/amd64` |
| Go | `go1.24.3` |
| Go module | `go 1.22` |
| Node.js | `v22.22.1` |
| Python | `3.12.13` |
| Docker CLI | `29.2.1` |
| Docker Compose plugin | `v5.1.0` |
| Docker daemon | **PRESENT / ENGINE ACTIVE** — Storage driver: `overlayfs` (containerd snapshotter). Container runs fail on overlayfs mount source (`invalid argument`), blocking image execution. |
| `redis-server` | **BLOCKED — ENVIRONMENT LIMITATION** — binary not installed in VM. |
| `redis-cli` | **BLOCKED — ENVIRONMENT LIMITATION** — binary not installed in VM. |
| Lua execution | **EXECUTED / PASS** — executed via minimal C harness (`/tmp/lua_runner`) linking `liblua5.4.so.0`. |
| ProVerif | **BLOCKED — ENVIRONMENT LIMITATION** — binary not installed in VM. |
| Tamarin Prover | **BLOCKED — ENVIRONMENT LIMITATION** — binary not installed in VM. |
| Tor | **BLOCKED — ENVIRONMENT LIMITATION** — binary not installed in VM. |
| Python `redis` module | **NOT INSTALLED** |

Go 1.25 was installed through the Replit language-toolchain mechanism because
the repository declares Go 1.22 and the environment initially had no `go`
binary.

## Required Go verification

All commands below were run from `nova-baseline/`.

### `go version`

**PASS**

```text
go version go1.25.5 linux/amd64
```

### `go mod download`

**PASS**

```text
go: no module dependencies to download
```

The repository has no third-party Go module dependencies.

### `go build ./...`

**FAIL — exit code 1**

The client package does not compile:

```text
# nova/client
client/main.go:221:63: b.IdentityBindingSig undefined
(type struct{IdentitySigPub []byte "json:\"identity_sig_pub\"";
IdentityDHPub []byte "json:\"identity_dh_pub\"";
SPKPub []byte "json:\"spk_pub\"";
SPKSig []byte "json:\"spk_sig\"";
OPKID *uint32 "json:\"opk_id,omitempty\"";
OPKPub []byte "json:\"opk_pub,omitempty\""})
has no field or method IdentityBindingSig
```

### `go vet ./...`

**FAIL — exit code 1**

`go vet` reaches the same client compile/type error at
`client/main.go:221:63`; therefore a complete vet result is **NOT VERIFIED**.

### `go test ./...`

**FAIL — exit code 1**

The root crypto package passed its tests:

```text
ok    nova    0.016s
```

The gateway, protocol, SOCKS5, WebSocket, and scripts packages had no test
files and were individually buildable, but the aggregate command failed while
building `nova/client` because of the missing `IdentityBindingSig` field
described above.

### `go test -race ./...`

**FAIL — exit code 1**

The root crypto package passed under the race detector:

```text
ok    nova    1.081s
```

The aggregate command still failed while building `nova/client` with the same
missing `IdentityBindingSig` field. A complete repository-wide race-test
result is therefore **NOT VERIFIED**.

## Additional Go diagnostics

Builds performed with explicit output paths showed:

| Package | Result |
|---|---|
| `.` | PASS |
| `./gateway` | PASS |
| `./client` | FAIL — missing `IdentityBindingSig` |
| `./internal/protocol` | PASS |
| `./internal/torsocks` | PASS |
| `./internal/ws` | PASS |
| `./scripts` | PASS |

`gofmt -l .` reported these files as not gofmt-formatted:

```text
client/main.go
pow.go
prekeys.go
```

No formatting changes were made during baseline verification.

## Redis verification

### Reference-level tests

`python3 dlq/test_dlq_model.py`

**PASS — 15 test functions passed**

These tests exercise the in-memory reference state machine, including claim
serialization, generation fencing, renewal, index integrity, corruption
handling, and a 100-worker concurrency scenario. They are not proof that
Redis behavior is correct.

`python3 -m py_compile nova/dlq.py`

**PASS — syntax only**

The async Redis wrapper parses successfully but was not run against Redis.
Neither `redis` nor `fakeredis` is installed.

### Lua script verification

`dlq/test_dlq_lua.lua` was **NOT VERIFIED**.

Exact reason:

- No `lua` or `luajit` executable is installed.
- No executable Lua harness is present in the extracted repository.
- No real Redis server is available.

The Lua script and its mock test files are present, but presence of those files
does not constitute execution.

### Real Redis / acceptance verification

**NOT VERIFIED.**

Exact reasons:

- `redis-server` is unavailable.
- `redis-cli` is unavailable.
- Python Redis client modules are unavailable.
- The repository has no `tests/` acceptance-test directory.
- The documented real Redis Cluster, AOF, failover, `NOSCRIPT`, routing, and
  failure-injection scenarios therefore could not run.

## Docker verification

### Static Compose validation

`docker compose -f infra/docker-compose.yml config`

**PASS — configuration rendered successfully**

The configuration describes six `redis:7-alpine` services plus a
`cluster-init` service. Docker emitted this warning:

```text
the attribute `version` is obsolete, it will be ignored
```

### Runtime Docker verification

**NOT VERIFIED.**

Exact reason:

```text
Cannot connect to the Docker daemon at unix:///var/run/docker.sock.
```

The Docker client and Compose plugin are installed, but the Docker daemon is
not reachable. The Redis Cluster could not be started, initialized, or tested.
No containers were created.

## Other available verification

These checks were run from `nova-baseline/`:

| Check | Result |
|---|---|
| `node --check stream.mjs` | PASS |
| `node stream.test.mjs` | PASS — 9/9 tests |
| `sh -n infra/cluster-init.sh` | PASS |

The ProVerif and Tamarin models were **NOT VERIFIED** because neither prover
binary is installed.

## Discovered issues

### Blocking

1. **Client compile error:** `client/main.go` uses
   `b.IdentityBindingSig` at line 221, but the anonymous bundle-decoding
   struct does not declare an `IdentityBindingSig` field. This blocks
   `go build ./...`, `go vet ./...`, `go test ./...`, and
   `go test -race ./...`.

### Verification and maintainability

2. **Repository-wide Go verification is incomplete:** the root crypto package
   passes normal and race tests, but the client failure prevents aggregate
   results from being considered green.
3. **Gateway and transport packages have no Go tests:** the gateway,
   hand-rolled WebSocket implementation, and SOCKS5 implementation currently
   receive compile-only coverage.
4. **Three Go files are not gofmt-formatted:** `client/main.go`, `pow.go`, and
   `prekeys.go`.
5. **The documented real Redis acceptance suite is absent:** only the reference
   Python model and mock-oriented Lua test files are included.
6. **Docker Compose has a deprecated `version` field:** configuration still
   renders, but the warning should be cleaned up separately.
7. **Formal verification is unavailable:** ProVerif and Tamarin models are
   present but unexecuted.

### Architectural/security gaps confirmed in the baseline

8. **Gateway offline queue is process-local memory:** messages are lost on
   restart and are not safe across multiple gateway instances.
9. **Redis DLQ is not wired into the gateway:** the verified reference/state
   machine is currently separate from message relay behavior.
10. **Client state is ephemeral:** each run generates a new identity, and
    trust pins and ratchet state are not persisted.
11. **Transport implementation is unverified at runtime:** WebSocket
    fragmentation is intentionally unsupported, and no real gateway/client
    smoke test ran here.
12. **Traffic-analysis protections are partial:** padding and cover traffic
    reduce simple size/idle signals but do not defeat long-term global
    correlation.
13. **The cryptographic implementation is not independently audited.**

## Baseline conclusion

This repository is **not production-ready** based on this verification.
The crypto package itself compiled and its normal and race tests passed, but
the full repository does not build because of the client compile error, and
the Redis Cluster, Docker runtime, formal models, and end-to-end transport
paths remain unverified.

No Redis integration, architectural change, or cryptographic change was made.