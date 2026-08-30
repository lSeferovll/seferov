"""
dlq_model.py — a pure-Python REFERENCE MODEL of the intended Redis/Lua DLQ
state machine (CLAIM / RENEW / BIND_EXISTING / COMMIT_CREATE with
generation fencing).

WHY THIS EXISTS (read this before trusting anything downstream): there is
no Redis server, no Docker, and no network access in the environment that
wrote this code — confirmed by trying `redis-server`, `pip install
fakeredis`, and `pip install redis`, all of which failed for lack of
network. That means nova/lua/dlq_write_generation.lua CANNOT be executed
against real Redis here, and CANNOT be called "tested."

What CAN be honestly tested here is the STATE MACHINE LOGIC itself —
exactly the part that carries the I-16/I-17/I-18 safety invariants — using
this in-memory model plus a real lock to stand in for Lua's atomicity.
dlq_write_generation.lua is written to mirror this model's logic exactly,
line for line where possible, specifically so a reviewer can diff them.

WHAT THIS DOES NOT PROVE: Redis Cluster routing (CROSSSLOT/MOVED), AOF
durability across restarts, replica promotion / forced failover behavior,
NOSCRIPT recovery, or real network partition / OUTCOME_UNKNOWN handling.
Those require the actual Gate 2/Gate 3/failure-injection tests against a
real 6-node cluster, which remain PENDING EMPIRICAL EXECUTION exactly as
the architecture document states. Do not let a green run of
test_dlq_model.py be mistaken for a green run of the real system.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Dict, Optional


# ---- Result codes (mirrors the doc's status list) -------------------------
CREATED = 1
EXISTING_BOUND = 2
ALREADY_CREATING = 3
INDEX_CONFLICT = -1
INDEX_STALE = -2
INVALID_TTL = -4
GENERATION_EXPIRED_OR_FENCED = -5
INVALID_DISCOVERY_ID = -6
INVALID_STATE_CORRUPTION = -7
INVALID_GENERATION_TOKEN = -8


@dataclass
class DLQStore:
    """In-memory stand-in for the three colocated Redis keys
    ({nova:X}:dlq:dedup:<event_id>, {nova:X}:dlq:index, {nova:X}:dlq:stream).
    A single lock stands in for Lua's single-threaded atomic execution —
    this is what makes the concurrency tests below meaningful for LOGIC
    correctness, though it is not a stand-in for real Redis network
    behavior (see module docstring).
    """

    dedup: Dict[str, str] = field(default_factory=dict)       # event_id -> state string
    dedup_expiry: Dict[str, float] = field(default_factory=dict)  # event_id -> unix ts
    index: Dict[str, str] = field(default_factory=dict)        # event_id -> entry_id
    stream: Dict[str, str] = field(default_factory=dict)       # entry_id -> event_id
    lock: threading.Lock = field(default_factory=threading.Lock)

    def _expire_if_due(self, event_id: str) -> None:
        exp = self.dedup_expiry.get(event_id)
        if exp is not None and time.time() >= exp:
            # Lease TTL expiry: CREATING -> NIL. DLQ:<id> states are not
            # subject to TTL expiry (they're durable, not leases).
            state = self.dedup.get(event_id)
            if state is not None and state.startswith("CREATING:"):
                del self.dedup[event_id]
                del self.dedup_expiry[event_id]

    def claim(self, event_id: str, generation: str, ttl_seconds: float) -> int:
        if ttl_seconds <= 0:
            return INVALID_TTL
        with self.lock:
            self._expire_if_due(event_id)
            state = self.dedup.get(event_id)
            if state == "CORRUPTED":
                return INVALID_STATE_CORRUPTION
            if state is None:
                self.dedup[event_id] = f"CREATING:{generation}"
                self.dedup_expiry[event_id] = time.time() + ttl_seconds
                return CREATED
            if state.startswith("CREATING:"):
                # Someone else (or this same generation, on a retried
                # request) already owns the lease.
                return ALREADY_CREATING
            if state.startswith("DLQ:"):
                return EXISTING_BOUND
            return INVALID_STATE_CORRUPTION

    def renew(self, event_id: str, generation: str, ttl_seconds: float) -> int:
        if ttl_seconds <= 0:
            return INVALID_TTL
        with self.lock:
            self._expire_if_due(event_id)
            state = self.dedup.get(event_id)
            if state == f"CREATING:{generation}":
                self.dedup_expiry[event_id] = time.time() + ttl_seconds
                return CREATED  # "RENEWED", reusing the CREATED code per doc's list
            # Covers: expired (state is None now), fenced by a newer
            # generation, or already committed to DLQ:<id> — all of these
            # must reject a stale renew, per I-18.
            return GENERATION_EXPIRED_OR_FENCED

    def commit_create(self, event_id: str, generation: str, entry_id: str) -> int:
        with self.lock:
            self._expire_if_due(event_id)
            state = self.dedup.get(event_id)
            if state != f"CREATING:{generation}":
                # This is I-17: no XADD-equivalent without exact generation
                # ownership. Covers expired, fenced-by-newer-generation, and
                # "never claimed" cases uniformly.
                return GENERATION_EXPIRED_OR_FENCED

            existing_index = self.index.get(event_id)
            if existing_index is not None and existing_index != entry_id:
                return INDEX_CONFLICT

            self.stream[entry_id] = event_id
            self.index[event_id] = entry_id
            self.dedup[event_id] = f"DLQ:{entry_id}"
            self.dedup_expiry.pop(event_id, None)
            return CREATED

    def bind_existing(self, event_id: str, discovered_entry_id: str) -> int:
        with self.lock:
            self._expire_if_due(event_id)
            existing_index = self.index.get(event_id)
            if existing_index is not None and existing_index != discovered_entry_id:
                return INDEX_CONFLICT

            found_event_id = self.stream.get(discovered_entry_id)
            if found_event_id is None:
                # Index (if present) pointed at a stream entry that isn't
                # there — fail closed rather than silently overwrite.
                return INDEX_STALE
            if found_event_id != event_id:
                return INVALID_DISCOVERY_ID

            self.index[event_id] = discovered_entry_id
            self.dedup[event_id] = f"DLQ:{discovered_entry_id}"
            self.dedup_expiry.pop(event_id, None)
            return EXISTING_BOUND

    # --- test/debug helpers, not part of the "production" surface ---
    def corrupt(self, event_id: str) -> None:
        with self.lock:
            self.dedup[event_id] = "CORRUPTED"

    def force_expire(self, event_id: str) -> None:
        with self.lock:
            self.dedup_expiry[event_id] = 0.0
            self._expire_if_due(event_id)
