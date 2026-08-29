# Metadata Minimization & Anonymity — honest architecture notes

This document exists because "maximum anonymity + maximum encryption +
minimum metadata + Cloudflare + Tor onion" was requested as a single
combined property. Some of those pieces work well together; two of them
are in direct tension with each other, and papering over that tension
would be exactly the kind of overclaiming this whole project has been
trying to move away from. Read this before wiring up deployment.

## 1. The real tension: Tor onion service + Cloudflare, together

**Putting a Tor hidden service behind Cloudflare undermines the anonymity
properties Tor exists to provide, and does not, by itself, give you
"maximum anonymity."** Concretely:

- A Tor onion service's whole point is that the server's network location
  is never exposed and connections are relayed through Tor's onion
  routing, so no single party (other than the endpoints) sees both "who is
  connecting" and "what they're connecting to."
- Cloudflare, as a centralized TLS-terminating reverse proxy, is a single
  third party that — depending on how it's wired in — can see plaintext
  HTTP, source metadata, timing, and connection patterns, and is subject
  to US legal process (subpoenas, NSLs) and its own operational logging.
  It becomes a new, centralized point of trust and potential
  deanonymization sitting in front of a system whose whole design goal was
  to avoid exactly that.
- If the goal is "reachable both over clearnet (via Cloudflare, for
  availability/DDoS protection) and over Tor (.onion, for anonymity)",
  that's a legitimate and common pattern — **but it must be two genuinely
  separate ingress paths**, not one path that routes Tor traffic through
  Cloudflare. Mixing them (e.g. a "Cloudflare Onion Service" / Tor-to-CF
  proxy config) reintroduces Cloudflare as a metadata-visible midpoint on
  what was supposed to be a Tor-only path, and should be treated as a
  clearnet-equivalent trust level, not an anonymity feature.

**Recommendation:** run two independent ingress configurations —
(a) a `.onion` v3 address served directly by the gateway/reverse proxy on
the origin, with no CDN/WAF in front of it, for people who need the
anonymity property, and (b) a separate clearnet domain behind Cloudflare
(or any CDN/WAF) for people who need availability/DDoS protection and
accept clearnet's metadata exposure. Don't advertise both as offering the
same anonymity guarantee — they don't, and a user choosing between them
needs to know that.

## 2. What this system can and cannot do about metadata, stated plainly

**Reduced by design (already in the merged crypto core + DLQ layer):**
- Message/file *content* is end-to-end encrypted client-side (X3DH +
  Double Ratchet, `nova` Go package) — the server relays ciphertext and
  cannot read plaintext even if fully compromised.
- The server does not persist plaintext session material by design
  (ephemeral session lifecycle, `Zeroize()` best-effort clearing).
- Redis coordination state (dedup/index/stream) stores `event_id` and
  opaque entry IDs, not message content.

**NOT reduced by this system, and not fixable by Tor/TLS/Cloudflare
choices alone — genuine open items:**
- **Traffic analysis / timing metadata.** Even fully encrypted, message
  size, timing, and frequency between two WebSocket endpoints leak
  information (who talks to whom, how often, roughly how much). Tor
  onion routing mitigates network-location metadata, not this. Padding,
  cover traffic, or batching would be needed to meaningfully reduce it,
  and none of that is implemented here — it's a real, unresolved gap, not
  a footnote.
- **Server-side connection/session logs.** The WebSocket gateway sees
  connection timing and, unless deliberately minimized, source IPs. Running
  behind Tor removes the IP; running behind Cloudflare does not (Cloudflare
  sees the real client IP by design, to do DDoS protection). Access logs,
  load balancer logs, and any APM/observability tooling are all realistic
  places metadata leaks even when application code is careful — this needs
  an explicit logging policy (see `nova/dlq.py`'s "never log plaintext"
  comment as the pattern to extend gateway-wide), not just an intention.
- **The `event_id` values themselves.** If `event_id` is derived from or
  correlatable with real user identifiers, the DLQ layer becomes a
  metadata store even though it stores no plaintext. `event_id` should be
  an opaque, unlinkable-to-identity value from the application layer's
  perspective, and this needs to be enforced by whatever generates it, not
  by the DLQ layer.
- **Identity authenticity vs. anonymity are separate axes.** The
  `TrustStore` TOFU pinning in `identity.go` gives you *some* assurance
  you're talking to the same key as last time — it says nothing about who
  holds that key, and pinning by a stable `peerID` is itself a
  correlatable identifier if `peerID` isn't chosen carefully.

## 3. "Maximum" is not a specification

"Maximum anonymity" and "maximum encryption" aren't actionable engineering
targets — they don't say which threat you're defending against, and
security/anonymity work is a set of tradeoffs (usability, cost,
availability) against a *specific* adversary model, not a dial you turn up
to 100. The threat model sections already in this repo
(`KNOWN_LIMITATIONS.md`, the Tamarin/ProVerif model comments) name specific
adversary capabilities on purpose, for exactly this reason. If there's a
specific adversary you're defending against (a curious server operator? a
network-level observer? a legal adversary with subpoena power over a
specific jurisdiction?), naming it would let this document — and the
deployment choices above — get much more concrete than "maximum."

## 4. What was added in this pass to actually reduce metadata (concrete, not aspirational)

The gateway/client layer added in this pass (`gateway/`, `client/`,
`internal/ws`, `internal/protocol`, `deploy/`) implements the following,
each honestly scoped:

- **Tor-only ingress, no clearnet/CDN fallback.** `deploy/torrc` +
  `gateway/main.go` binding to `127.0.0.1` only means there is no
  clearnet path to correlate against — resolving the tension in section 1
  by simply not offering the conflicting option.
- **Fixed-size padding buckets** (`internal/protocol`'s `Pad`/`Unpad`):
  every on-wire frame is one of a small number of sizes regardless of
  actual content length, so exact plaintext-adjacent length isn't
  directly readable off the wire.
- **Bidirectional cover traffic**: both `gateway/main.go`'s
  `coverTrafficLoop` and `client/main.go`'s `clientCoverTrafficLoop` send
  randomly-jittered dummy padded frames, so an idle connection isn't
  trivially distinguishable from a quiet-but-active one by packet
  presence/absence alone.
- **Opaque `peer_id`**: the gateway never asks for or requires a
  real-world identifier; the protocol's `HELLO`/bundle messages carry
  only whatever string the client chooses.
- **Tor v3 client authorization support** (`deploy/torrc`'s commented
  section): lets you make the onion service invisible to unauthorized Tor
  users entirely, not just PoW-gated for users who already found it.
- **PoW instead of IP-based rate limiting**: fits naturally with Tor,
  where per-IP limiting is meaningless/wrong anyway — `pow.go`'s engine
  doesn't need or want any IP information at all.
- **Systemd sandboxing** (`deploy/systemd/nova-gateway.service`): limits
  what a compromised gateway process could read/exfiltrate, which matters
  for metadata exposure beyond just the application-layer design.

None of the above touches the still-open items in section 2 (traffic
timing/volume correlation, connection/session logs elsewhere in the
stack, `event_id` correlatability if wired to the DLQ layer, identity
authenticity vs. anonymity). Read section 2 before assuming this pass
"solved" metadata minimization — it made concrete, real progress on a
specific, named subset of it.
