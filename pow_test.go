package nova

import (
	"crypto/sha256"
	"testing"
	"time"
)

// TestPoWClientCanSolveWithoutServerSecret is the direct regression test
// for the prior version's core design flaw: the puzzle digest was
// HMAC(serverSecret, ...), which a real client (who never has
// serverSecret) could not compute at all. Here the "client" logic only
// ever touches ch.ID, ch.Nonce, ch.Difficulty, and ch.Token — all sent to
// it in the clear — and never touches the engine's internal secret.
func TestPoWClientCanSolveWithoutServerSecret(t *testing.T) {
	pow, err := NewPoWEngine(time.Minute)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	ch, err := pow.IssueChallenge(8) // small difficulty for a fast test
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	issuedAt := time.Now()

	solution := clientSolve(t, *ch, 1_000_000)
	if solution == nil {
		t.Fatal("client failed to find a solution within budget")
	}
	if err := pow.VerifySolution(*ch, solution, issuedAt); err != nil {
		t.Fatalf("expected valid solution to verify, got: %v", err)
	}
}

func clientSolve(t *testing.T, ch Challenge, maxAttempts int) []byte {
	t.Helper()
	for i := 0; i < maxAttempts; i++ {
		candidate := []byte{byte(i), byte(i >> 8), byte(i >> 16)}
		buf := append(append(append([]byte{}, ch.ID[:]...), ch.Token...), candidate...)
		digest := sha256.Sum256(buf)
		if hasLeadingZeroBits(digest[:], ch.Difficulty) {
			return candidate
		}
	}
	return nil
}

// TestPoWChallengeBurningRequiresValidSolution is the regression test for
// the prior "challenge-burning" DoS: an attacker submitting garbage before
// the legitimate solver responded used to permanently mark the challenge
// ID as claimed, denying the legitimate client. Now claiming only happens
// after a confirmed-valid solution.
func TestPoWChallengeBurningRequiresValidSolution(t *testing.T) {
	pow, _ := NewPoWEngine(time.Minute)
	ch, _ := pow.IssueChallenge(8)
	issuedAt := time.Now()

	// Attacker submits garbage first — must not consume the challenge.
	if err := pow.VerifySolution(*ch, []byte("garbage"), issuedAt); err == nil {
		t.Fatal("expected garbage solution to be rejected")
	}

	solution := clientSolve(t, *ch, 1_000_000)
	if solution == nil {
		t.Fatal("no solution found")
	}
	if err := pow.VerifySolution(*ch, solution, issuedAt); err != nil {
		t.Fatalf("legitimate solver was denied after attacker garbage: %v", err)
	}
}

func TestPoWSameSolutionCannotBeReplayed(t *testing.T) {
	pow, _ := NewPoWEngine(time.Minute)
	ch, _ := pow.IssueChallenge(8)
	issuedAt := time.Now()

	solution := clientSolve(t, *ch, 1_000_000)
	if solution == nil {
		t.Fatal("no solution found")
	}
	if err := pow.VerifySolution(*ch, solution, issuedAt); err != nil {
		t.Fatalf("first submission: %v", err)
	}
	if err := pow.VerifySolution(*ch, solution, issuedAt); err != ErrChallengeReplayed {
		t.Fatalf("expected ErrChallengeReplayed on second submission, got %v", err)
	}
}

func TestPoWDifficultyBoundsRejected(t *testing.T) {
	pow, _ := NewPoWEngine(time.Minute)
	if _, err := pow.IssueChallenge(MaxDifficultyBits + 1); err != ErrDifficultyOutOfBounds {
		t.Fatalf("expected ErrDifficultyOutOfBounds, got %v", err)
	}
	if _, err := pow.IssueChallenge(0); err != ErrDifficultyOutOfBounds {
		t.Fatalf("expected ErrDifficultyOutOfBounds for zero difficulty, got %v", err)
	}
}

func TestPoWExpiredChallengeRejected(t *testing.T) {
	pow, _ := NewPoWEngine(time.Millisecond)
	ch, _ := pow.IssueChallenge(4)
	issuedAt := time.Now()
	time.Sleep(5 * time.Millisecond)
	if err := pow.VerifySolution(*ch, []byte{0}, issuedAt); err != ErrChallengeExpired {
		t.Fatalf("expected ErrChallengeExpired, got %v", err)
	}
}

func TestPoWForgedTokenRejected(t *testing.T) {
	pow, _ := NewPoWEngine(time.Minute)
	ch, _ := pow.IssueChallenge(8)
	forged := *ch
	forged.Token = append([]byte{}, ch.Token...)
	forged.Token[0] ^= 0xFF
	issuedAt := time.Now()
	if err := pow.VerifySolution(forged, []byte{0}, issuedAt); err != ErrChallengeForged {
		t.Fatalf("expected ErrChallengeForged, got %v", err)
	}
}
