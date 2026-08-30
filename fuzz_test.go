package nova

import (
	"sync"
	"testing"
	"time"
)

// FuzzPoWVerifySolution fixes the prior stateful-replay bug where every
// fuzz case reused the same fixed challenge ID, making every case after
// the first uninformative ("already claimed"). Here a fresh challenge is
// issued inside the fuzz function itself.
func FuzzPoWVerifySolution(f *testing.F) {
	f.Add([]byte("valid-nonce-bytes"), uint32(8))
	f.Add([]byte(""), uint32(0))
	f.Add([]byte("a-fairly-long-nonce-used-to-exercise-the-max-nonce-length-bound"), uint32(64))

	pow, err := NewPoWEngine(time.Minute)
	if err != nil {
		f.Fatalf("init: %v", err)
	}

	f.Fuzz(func(t *testing.T, nonce []byte, difficultyBits uint32) {
		ch, err := pow.IssueChallenge(clampDifficulty(difficultyBits))
		if err != nil {
			return // bounds rejection is an acceptable, non-panicking outcome
		}
		issuedAt := time.Now()
		// The function must never panic regardless of malformed input.
		_ = pow.VerifySolution(*ch, nonce, issuedAt)
	})
}

func clampDifficulty(d uint32) uint32 {
	if d == 0 {
		return 1
	}
	if d > MaxDifficultyBits {
		return MaxDifficultyBits
	}
	return d
}

// FuzzOPKStoreConcurrency fixes the prior version's bug where three
// goroutines were launched with `go store.Consume(...)` and never waited
// on or checked — the fuzz function could return before they even ran, and
// nothing was ever asserted. Here we wait for all three and assert the
// actual security property: exactly one success per OPK id, independent
// ids both succeed.
func FuzzOPKStoreConcurrency(f *testing.F) {
	f.Add(uint32(100), uint32(200))

	f.Fuzz(func(t *testing.T, seedID1, seedID2 uint32) {
		if seedID1 == seedID2 {
			seedID2++
		}
		store := NewOPKStore()
		opkA, err := GenerateOneTimePreKey(seedID1)
		if err != nil {
			t.Fatalf("gen a: %v", err)
		}
		opkB, err := GenerateOneTimePreKey(seedID2)
		if err != nil {
			t.Fatalf("gen b: %v", err)
		}
		store.Add(opkA)
		store.Add(opkB)

		var wg sync.WaitGroup
		id1Results := make(chan bool, 2)
		id2Results := make(chan bool, 1)

		wg.Add(3)
		go func() { defer wg.Done(); _, err := store.Consume(seedID1); id1Results <- err == nil }()
		go func() { defer wg.Done(); _, err := store.Consume(seedID1); id1Results <- err == nil }()
		go func() { defer wg.Done(); _, err := store.Consume(seedID2); id2Results <- err == nil }()
		wg.Wait()
		close(id1Results)
		close(id2Results)

		successes1 := 0
		for ok := range id1Results {
			if ok {
				successes1++
			}
		}
		successes2 := 0
		for ok := range id2Results {
			if ok {
				successes2++
			}
		}
		if successes1 != 1 {
			t.Fatalf("expected exactly one success consuming seedID1=%d concurrently, got %d", seedID1, successes1)
		}
		if successes2 != 1 {
			t.Fatalf("expected exactly one success consuming independent seedID2=%d, got %d", seedID2, successes2)
		}
	})
}
