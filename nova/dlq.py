"""
dlq.py — async Python wrapper around the Redis DLQ Lua script.

HONESTY NOTE: `redis` (redis-py) is not installed and cannot be installed
in the environment that wrote this file (no network — confirmed via `pip
install redis` failing above). This file is therefore syntax-checked only
(`python3 -m py_compile dlq.py`), NOT executed against a real Redis
connection. The state-machine decisions it delegates to Lua are the part
that was actually verified (dlq/test_dlq_model.py + dlq/test_dlq_lua.lua);
this file's own logic — EVALSHA/NOSCRIPT retry, timeout classification,
heartbeat cancellation, reconciliation — has NOT been exercised and should
be covered by tests/acceptance/* against a real Redis instance before
being trusted.
"""

from __future__ import annotations

import asyncio
import enum
import logging
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

logger = logging.getLogger("nova.dlq")

LUA_SCRIPT_PATH = Path(__file__).parent / "lua" / "dlq_write_generation.lua"


class Outcome(enum.Enum):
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
    # Not a Lua return value — assigned here when the RTT to Redis was lost
    # and we genuinely cannot tell whether the script ran.
    OUTCOME_UNKNOWN = 0


_CODE_TO_OUTCOME = {o.value: o for o in Outcome}


@dataclass
class ShardKeys:
    """The three colocated keys for one {nova:<shard>} hash tag."""
    dedup: str
    index: str
    stream: str

    @classmethod
    def for_shard(cls, shard: str, event_id: str) -> "ShardKeys":
        return cls(
            dedup=f"{{nova:{shard}}}:dlq:dedup:{event_id}",
            index=f"{{nova:{shard}}}:dlq:index",
            stream=f"{{nova:{shard}}}:dlq:stream",
        )


class DLQClient:
    """
    Wraps a redis(-py) asyncio client (RedisCluster or Redis) with:
      - SCRIPT LOAD + EVALSHA, falling back to a single reload-and-retry on
        NOSCRIPT only (never on any other error — see run()).
      - Timeout/connection-error classification into OUTCOME_UNKNOWN rather
        than a blind retry, since a lost connection does not tell us
        whether the script already executed server-side.
      - A background RENEW heartbeat with clean cancellation.
    """

    def __init__(self, redis_client, shard: str):
        self._redis = redis_client
        self._shard = shard
        self._sha: Optional[str] = None
        self._script_text = LUA_SCRIPT_PATH.read_text()

    async def _ensure_sha(self) -> str:
        if self._sha is None:
            self._sha = await self._redis.script_load(self._script_text)
        return self._sha

    async def run(self, keys: ShardKeys, action: str, event_id: str,
                   arg3: str = "", arg4: str = "") -> Outcome:
        """
        Runs one DLQ action. Returns OUTCOME_UNKNOWN (never raises for
        network-level failures) when we cannot determine whether the
        script executed. Callers MUST treat OUTCOME_UNKNOWN as "go
        reconcile", not as "safe to retry blindly" — retrying COMMIT_CREATE
        blindly after a lost connection could double-XADD if the original
        call actually landed.
        """
        sha = await self._ensure_sha()
        redis_keys = [keys.dedup, keys.index, keys.stream]
        argv = [action, event_id, arg3, arg4]

        try:
            raw = await self._redis.evalsha(sha, len(redis_keys), *redis_keys, *argv)
        except Exception as e:  # noqa: BLE001 — classified below
            msg = str(e)
            if "NOSCRIPT" in msg:
                # The script cache was lost (e.g. after a Redis restart or
                # FLUSHALL of the script cache). This is the ONE case where
                # a blind retry is safe: we know for certain the original
                # call did not execute (Redis refused it before running
                # anything), so reloading and re-issuing cannot double-run
                # the action.
                logger.warning("dlq: NOSCRIPT for shard=%s, reloading script", self._shard)
                self._sha = None
                sha = await self._ensure_sha()
                try:
                    raw = await self._redis.evalsha(sha, len(redis_keys), *redis_keys, *argv)
                except Exception as e2:  # noqa: BLE001
                    logger.error("dlq: NOSCRIPT retry itself failed: %s", e2)
                    return Outcome.OUTCOME_UNKNOWN
            elif _is_timeout_or_connection_error(e):
                # We genuinely do not know whether the script ran on the
                # server before the connection dropped. Do NOT retry
                # COMMIT_CREATE / RENEW / CLAIM here — surface
                # OUTCOME_UNKNOWN and let the caller reconcile against
                # authoritative state (dedup/index/stream) instead.
                logger.warning("dlq: timeout/connection error for shard=%s action=%s: %s",
                                self._shard, action, e)
                return Outcome.OUTCOME_UNKNOWN
            else:
                raise

        return _CODE_TO_OUTCOME.get(int(raw), Outcome.OUTCOME_UNKNOWN)

    async def reconcile(self, keys: ShardKeys, event_id: str) -> Outcome:
        """
        Determines authoritative state after an OUTCOME_UNKNOWN, by reading
        (not writing) dedup/index/stream state directly, rather than
        re-issuing the ambiguous write.
        """
        state = await self._redis.get(keys.dedup)
        if state is None:
            return Outcome.OUTCOME_UNKNOWN  # genuinely never happened, or already expired
        state = state.decode() if isinstance(state, bytes) else state
        if state.startswith("DLQ:"):
            return Outcome.EXISTING_BOUND
        if state.startswith("CREATING:"):
            return Outcome.ALREADY_CREATING
        if state == "CORRUPTED":
            return Outcome.INVALID_STATE_CORRUPTION
        return Outcome.OUTCOME_UNKNOWN


def _is_timeout_or_connection_error(e: Exception) -> bool:
    name = type(e).__name__
    return name in ("TimeoutError", "ConnectionError", "ConnectionResetError")


class Heartbeat:
    """
    Background RENEW loop for a held CLAIM lease.

    IMPORTANT (stated in the architecture doc and repeated here so it's not
    lost): a running heartbeat is liveness evidence, not a correctness
    proof. If the lease TTL elapses before a RENEW lands (e.g. a long GC
    pause, a slow network), another worker may claim the same event_id with
    a new generation. Every state transition this worker makes afterward is
    still checked against its OWN generation token by the Lua script's
    fencing logic — the heartbeat existing does not bypass that check, nor
    should any caller assume it does.
    """

    def __init__(self, client: DLQClient, keys: ShardKeys, event_id: str,
                 generation: str, ttl_seconds: float, interval_seconds: float):
        self._client = client
        self._keys = keys
        self._event_id = event_id
        self._generation = generation
        self._ttl_seconds = ttl_seconds
        self._interval_seconds = interval_seconds
        self._stop_event = asyncio.Event()
        self._task: Optional[asyncio.Task] = None
        self.last_outcome: Optional[Outcome] = None

    def start(self) -> None:
        self._task = asyncio.create_task(self._loop())

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.last_outcome = await self._client.run(
                    self._keys, "RENEW", self._event_id,
                    arg3=self._generation, arg4=str(self._ttl_seconds),
                )
                if self.last_outcome == Outcome.GENERATION_EXPIRED_OR_FENCED:
                    # We've been fenced out. Stop renewing — continuing
                    # would just spam a lease we no longer own.
                    logger.warning("dlq: heartbeat for event_id=%s generation=%s "
                                    "fenced out, stopping", self._event_id, self._generation)
                    return
            except Exception:  # noqa: BLE001
                logger.exception("dlq: heartbeat RENEW raised unexpectedly")

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._interval_seconds)
            except asyncio.TimeoutError:
                pass  # normal case: interval elapsed, loop again

    async def stop(self) -> None:
        """Stops the heartbeat and waits for the task to actually finish —
        the prior audit's concern was exactly a background task that never
        gets awaited/cancelled cleanly (a leak). Both are done here."""
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
