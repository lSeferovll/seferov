# DEPLOY.md — standing up nova-gateway behind a Tor onion service

**Read `KNOWN_LIMITATIONS.md` first.** Nothing below has been run in the
environment that wrote it (no Go toolchain, no Tor daemon, no network —
confirmed by a failed `apt-get install golang-go` returning `403
Forbidden`, logged for you to verify yourself). This is a real,
specific procedure, not a placeholder — follow it, and where a step fails
in a way this guide didn't anticipate, that's real information; fix
forward and, ideally, feed it back into this file.

## 0. What you're building

```
nova-client (your laptop, anywhere)
      │  SOCKS5 (Tor)
      ▼
  Tor network
      │  onion routing — your real IP is never seen by the server
      ▼
nova_gateway.onion:80  (a Tor v3 hidden service, on the server)
      │  Tor maps this to 127.0.0.1:8787 ONLY — no public port is ever opened
      ▼
nova-gateway process (loopback-bound, systemd-sandboxed)
```

No Cloudflare, no clearnet fallback, no CDN. Per your explicit requirement
("kim kimlə nə vaxt haradan yazışır melumatları xoşa gəlməz"), this
deployment is **Tor-only, single ingress path** — see
`docs/METADATA_AND_ANONYMITY.md` for exactly why mixing in a centralized
CDN would work against that goal, so it's deliberately not offered as an
option here.

## 1. Server: install Go and build the gateway

```bash
# Debian/Ubuntu — verify the current recommended install method at
# https://go.dev/doc/install when you actually run this; package names
# and versions drift and this could not be checked live.
sudo apt-get update
sudo apt-get install -y golang-go   # or install from go.dev tarball for a newer version

cd /path/to/nova-v1.5.3
go build -o /tmp/nova-gateway ./gateway
go build -o /tmp/nova-client ./client

# Run every check this repo already has, on real Go this time:
go vet ./...
go test -race -v ./...
go run scripts/model_sync_guard.go
```

If any of the above fails, that's the FIRST real Go-level verification
this codebase will have had — fix what it reports before proceeding. Do
not skip straight to deployment on an unbuilt/untested binary.

```bash
sudo mkdir -p /opt/nova/bin
sudo cp /tmp/nova-gateway /opt/nova/bin/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin nova-gateway
```

## 2. Server: install and configure Tor

```bash
sudo apt-get install -y tor
```

Debian/Ubuntu's `tor` package supports multiple named instances so this
service's Tor process is isolated from any other Tor usage on the same
host:

```bash
sudo tor-instance-create nova
sudo cp deploy/torrc /etc/tor/instances/nova/torrc
sudo chown -R debian-tor:debian-tor /etc/tor/instances/nova
sudo systemctl enable --now tor@nova
```

(Exact instance-management commands vary slightly by distro/Tor version —
`tor-instance-create` is Debian/Ubuntu-specific; on other distros, run a
second `tor` process pointed at `deploy/torrc` via `-f` and your own
systemd unit modeled on `deploy/systemd/nova-gateway.service`.)

Get your onion address:

```bash
sudo cat /var/lib/tor/nova_gateway/hostname
# e.g. abcdefghijklmnop1234567890qrstuvwxyz1234567890abcdefghij.onion
```

**This file is the service's identity. Back up the entire
`/var/lib/tor/nova_gateway/` directory offline, encrypted, now** — losing
it means losing the .onion address permanently; someone else obtaining a
copy means they can impersonate this service.

## 3. Server: install and start the gateway

```bash
sudo cp deploy/systemd/nova-gateway.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now nova-gateway
sudo systemctl status nova-gateway   # confirm it's listening on 127.0.0.1:8787
```

Confirm nothing is listening on any public interface:

```bash
sudo ss -tlnp | grep 8787
# MUST show 127.0.0.1:8787 only — if you see 0.0.0.0:8787 or a public IP,
# STOP and fix gateway/main.go's listenAddr before going further.
```

## 4. Client: connect through Tor

Every user needs a local Tor daemon (Tor Browser bundles one; or run
`tor` standalone with a `SocksPort` enabled).

```bash
go build -o nova-client ./client
./nova-client -onion "abcdefgh....onion:80" -id "alice-opaque-id-1" -tor-proxy 127.0.0.1:9050
```

In a second terminal (or on a second machine), Bob does the same with his
own `-id`, then Alice runs again with `-peer "bobs-opaque-id"` to start a
conversation.

### Client-side Tor settings (stream isolation)

To stop your Tor client from reusing the same circuit for two unrelated
conversations (which would let an observer correlate them as "the same
person, roughly the same time" even without breaking the anonymity
network itself), give each conversation its own SOCKS credentials so Tor
builds a fresh, unlinked circuit per conversation:

```
# in your local torrc:
SocksPort 9050 IsolateSOCKSAuth
```

and pass distinct SOCKS5 username/password pairs per conversation. The
current `internal/torsocks` implementation uses no-auth SOCKS5 for
simplicity (see its doc comment) — adding per-conversation SOCKS
credentials is a concrete, scoped next improvement, not done in this pass.

## 5. Verifying it actually works

```bash
# On the server, watch the log:
journalctl -u nova-gateway -f

# From a client machine, confirm the .onion resolves and the WS upgrade
# succeeds (you should see "connected." from nova-client, then the PoW
# solving log line, then "published bundle for peer_id=...").
```

If two clients exchange a message and each prints `< <the other's text>`
without an error, the full stack — Tor onion routing, WebSocket framing,
PoW gate, X3DH handshake with identity+SPK binding verification, Double
Ratchet encrypt/decrypt, size-bucket padding, and cover traffic — is
working end to end for the first time. **Log that result somewhere** —
per this project's own stated rule, that's the only thing that turns
"written" into "PASS."

## 6. What this deployment does NOT yet include

See `KNOWN_LIMITATIONS.md`'s full list; the highlights relevant to going
from "works for two people testing it" to "safe to actually rely on":

- Offline message delivery is in-memory only (lost on gateway restart) —
  wiring to the already-verified Redis DLQ layer is the next step.
- No persistent client-side identity/trust-store storage across restarts
  — `TrustStore` (identity.go) exists but the CLI client doesn't call it
  yet.
- No client authorization (Tor v3 stealth auth) configured by default —
  see `deploy/torrc`'s commented section if you want the service
  invisible to unauthorized Tor users, not just PoW-gated.
- Traffic-analysis resistance is partial (padding + cover traffic), not
  complete — see `docs/METADATA_AND_ANONYMITY.md`.
- No independent security audit of any of this.
