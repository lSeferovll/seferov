"""
test_dlq_model.py — REAL, EXECUTED tests of dlq_model.DLQStore.

Run with: python3 test_dlq_model.py
(kept dependency-free — no pytest required — so it runs in environments
with no network/package access, same constraint the model itself notes)
"""

import sys
import threading

sys.path.insert(0, ".")
from dlq_model import (  # noqa: E402
    DLQStore,
    CREATED,
    EXISTING_BOUND,
    ALREADY_CREATING,
    INDEX_CONFLICT,
    INDEX_STALE,
    INVALID_TTL,
    GENERATION_EXPIRED_OR_FENCED,
    INVALID_DISCOVERY_ID,
    INVALID_STATE_CORRUPTION,
)

FAILURES = []


def check(name, condition):
    if condition:
        print(f"PASS: {name}")
    else:
        print(f"FAIL: {name}")
        FAILURES.append(name)


# ---- I-16: Creation Serialization -----------------------------------------

def test_claim_is_serialized():
    store = DLQStore()
    r1 = store.claim("evt-1", "g1", ttl_seconds=30)
    r2 = store.claim("evt-1", "g2", ttl_seconds=30)
    check("I-16 first CLAIM wins (CREATED)", r1 == CREATED)
    check("I-16 second CLAIM sees ALREADY_CREATING", r2 == ALREADY_CREATING)


def test_100_workers_single_authoritative_entry():
    store = DLQStore()
    winners = []
    lock = threading.Lock()

    def worker(i):
        gen = f"g{i}"
        result = store.claim("evt-race", gen, ttl_seconds=30)
        if result == CREATED:
            commit_result = store.commit_create("evt-race", gen, f"entry-{i}")
            with lock:
                winners.append((i, result, commit_result))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(100)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    check("I-16 100 workers -> exactly 1 stream entry", len(store.stream) == 1)
    check("I-16 100 workers -> exactly 1 CLAIM winner reached commit_create",
          len(winners) == 1)
    check("I-16 index and dedup agree on the single authoritative entry",
          list(store.index.values())[0] in store.stream
          and store.dedup[list(store.index.keys())[0]] == f"DLQ:{list(store.index.values())[0]}")


# ---- I-17: No Unfenced DLQ Creation ----------------------------------------

def test_unfenced_commit_is_rejected():
    store = DLQStore()
    # Never claimed at all.
    r = store.commit_create("evt-2", "g1", "entry-x")
    check("I-17 commit without any prior CLAIM is fenced", r == GENERATION_EXPIRED_OR_FENCED)
    check("I-17 unfenced commit does not create a stream entry", "entry-x" not in store.stream)


def test_stale_generation_cannot_commit():
    store = DLQStore()
    store.claim("evt-3", "g1", ttl_seconds=30)
    store.force_expire("evt-3")
    store.claim("evt-3", "g2", ttl_seconds=30)  # new owner
    r = store.commit_create("evt-3", "g1", "entry-stale")  # old (g1) tries to commit
    check("I-17 stale-generation commit is fenced", r == GENERATION_EXPIRED_OR_FENCED)
    check("I-17 stale commit does not create a stream entry", "entry-stale" not in store.stream)


def test_unknown_generation_cannot_commit():
    store = DLQStore()
    store.claim("evt-4", "g1", ttl_seconds=30)
    r = store.commit_create("evt-4", "wrong-token", "entry-y")
    check("I-17 wrong generation token is fenced", r == GENERATION_EXPIRED_OR_FENCED)


def test_concurrent_commit_cannot_duplicate():
    store = DLQStore()
    store.claim("evt-5", "g1", ttl_seconds=30)
    results = []
    lock = threading.Lock()

    def committer(entry_id):
        r = store.commit_create("evt-5", "g1", entry_id)
        with lock:
            results.append((entry_id, r))

    threads = [threading.Thread(target=committer, args=(f"entry-{i}",)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    successes = [r for r in results if r[1] == CREATED]
    check("I-17 concurrent commits with same generation -> exactly 1 success",
          len(successes) == 1)
    check("I-17 concurrent commits -> exactly 1 stream entry", len(store.stream) == 1)


# ---- I-18: No Stale Generation Lease Renewal -------------------------------

def test_current_generation_can_renew():
    store = DLQStore()
    store.claim("evt-6", "g1", ttl_seconds=30)
    r = store.renew("evt-6", "g1", ttl_seconds=30)
    check("I-18 current generation can renew", r == CREATED)


def test_stale_generation_cannot_renew():
    store = DLQStore()
    store.claim("evt-7", "g1", ttl_seconds=30)
    store.force_expire("evt-7")
    store.claim("evt-7", "g2", ttl_seconds=30)  # new generation takes over
    r = store.renew("evt-7", "g1", ttl_seconds=30)  # stale g1 tries to renew
    check("I-18 stale generation cannot renew", r == GENERATION_EXPIRED_OR_FENCED)
    # And g2's lease must be untouched by g1's failed renew attempt.
    check("I-18 stale renew does not affect the new generation's state",
          store.dedup["evt-7"] == "CREATING:g2")


def test_expired_generation_cannot_renew():
    store = DLQStore()
    store.claim("evt-8", "g1", ttl_seconds=30)
    store.force_expire("evt-8")
    r = store.renew("evt-8", "g1", ttl_seconds=30)
    check("I-18 expired generation cannot renew", r == GENERATION_EXPIRED_OR_FENCED)


# ---- Corrupt state ----------------------------------------------------------

def test_corrupt_state_rejected_by_claim():
    store = DLQStore()
    store.corrupt("evt-9")
    r = store.claim("evt-9", "g1", ttl_seconds=30)
    check("corrupt state rejected by CLAIM", r == INVALID_STATE_CORRUPTION)
    check("corrupt state is not silently overwritten", store.dedup["evt-9"] == "CORRUPTED")


# ---- Index integrity ---------------------------------------------------------

def test_stale_index_fails_closed():
    store = DLQStore()
    # Simulate an index entry pointing at a stream entry that was trimmed.
    store.index["evt-10"] = "entry-trimmed"
    r = store.bind_existing("evt-10", "entry-trimmed")
    check("stale index (points at missing stream entry) fails closed", r == INDEX_STALE)
    check("stale index path does not fabricate a dedup state",
          store.dedup.get("evt-10") is None)


def test_index_event_id_exact_match():
    store = DLQStore()
    # evt-11 has NO prior index entry yet — this isolates the
    # exact-match/discovery check from the INDEX_CONFLICT check (which, per
    # the spec, is checked first and would otherwise mask this path; see
    # test_bind_existing_conflict for that case).
    store.stream["entry-12"] = "evt-OTHER"  # a different event occupies entry-12
    r = store.bind_existing("evt-11", "entry-12")  # wrong entry for this event
    check("bind_existing rejects a discovered entry belonging to a different event",
          r == INVALID_DISCOVERY_ID)


def test_bind_existing_conflict():
    store = DLQStore()
    store.claim("evt-12", "g1", ttl_seconds=30)
    store.commit_create("evt-12", "g1", "entry-12a")
    r = store.bind_existing("evt-12", "entry-12b")  # index already points elsewhere
    check("bind_existing conflict is rejected", r == INDEX_CONFLICT)
    check("index is not overwritten on conflict", store.index["evt-12"] == "entry-12a")


def test_existing_index_reused():
    store = DLQStore()
    store.claim("evt-13", "g1", ttl_seconds=30)
    store.commit_create("evt-13", "g1", "entry-13")
    r = store.bind_existing("evt-13", "entry-13")  # same entry, should succeed idempotently
    check("bind_existing with the same entry as the existing index succeeds",
          r == EXISTING_BOUND)


def test_invalid_ttl_rejected():
    store = DLQStore()
    r = store.claim("evt-14", "g1", ttl_seconds=0)
    check("zero/negative TTL is rejected", r == INVALID_TTL)


if __name__ == "__main__":
    tests = [
        test_claim_is_serialized,
        test_100_workers_single_authoritative_entry,
        test_unfenced_commit_is_rejected,
        test_stale_generation_cannot_commit,
        test_unknown_generation_cannot_commit,
        test_concurrent_commit_cannot_duplicate,
        test_current_generation_can_renew,
        test_stale_generation_cannot_renew,
        test_expired_generation_cannot_renew,
        test_corrupt_state_rejected_by_claim,
        test_stale_index_fails_closed,
        test_index_event_id_exact_match,
        test_bind_existing_conflict,
        test_existing_index_reused,
        test_invalid_ttl_rejected,
    ]
    for t in tests:
        t()

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILED: {FAILURES}")
        sys.exit(1)
    else:
        print(f"All {len(tests)} test functions PASSED (reference-model level; "
              "NOT a substitute for real Redis Cluster/failure-injection tests).")
