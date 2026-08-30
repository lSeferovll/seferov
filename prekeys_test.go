package nova

import (
	"sync"
	"testing"
)

func TestOPKStoreAtomicConsumption(t *testing.T) {
	store := NewOPKStore()
	opk, err := GenerateOneTimePreKey(1001)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	store.Add(opk)

	const attempts = 10
	var wg sync.WaitGroup
	results := make(chan bool, attempts)
	wg.Add(attempts)
	for i := 0; i < attempts; i++ {
		go func() {
			defer wg.Done()
			_, err := store.Consume(1001)
			results <- err == nil
		}()
	}
	wg.Wait()
	close(results)

	successes := 0
	for ok := range results {
		if ok {
			successes++
		}
	}
	// This is the actual security property: across N concurrent attempts on
	// the SAME opk id, exactly one may succeed. The prior test never
	// waited for its goroutines and never asserted this count.
	if successes != 1 {
		t.Fatalf("expected exactly 1 successful consumption across %d concurrent attempts, got %d", attempts, successes)
	}
}

func TestOPKStoreIndependentKeysBothSucceed(t *testing.T) {
	store := NewOPKStore()
	opkA, _ := GenerateOneTimePreKey(1)
	opkB, _ := GenerateOneTimePreKey(2)
	store.Add(opkA)
	store.Add(opkB)

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); _, err := store.Consume(1); errs <- err }()
	go func() { defer wg.Done(); _, err := store.Consume(2); errs <- err }()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("expected independent OPKs to both succeed, got: %v", err)
		}
	}
}

func TestOPKStoreNotFound(t *testing.T) {
	store := NewOPKStore()
	if _, err := store.Consume(999); err != ErrOPKNotFound {
		t.Fatalf("expected ErrOPKNotFound, got %v", err)
	}
}
