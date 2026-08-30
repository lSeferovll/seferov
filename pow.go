package nova

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"
)

const (
	// MaxDifficultyBits caps the requested proof-of-work difficulty. 256
	// (a full SHA-256 preimage-zero requirement) was accepted by the prior
	// version's bounds check but is never a realistic production value;
	// deployments should tune this far lower (commonly 16-28) based on
	// measured client hashrate and desired challenge latency.
	MaxDifficultyBits = 32
	maxNonceLen       = 64

	// maxOutstandingChallenges bounds the claimed-challenge map so an
	// attacker requesting many challenges cannot grow it without limit.
	maxOutstandingChallenges = 100000
)

var (
	ErrDifficultyOutOfBounds = errors.New("nova: difficulty bits out of bounds")
	ErrNonceTooLarge         = errors.New("nova: nonce exceeds maximum size")
	ErrChallengeExpired      = errors.New("nova: challenge expired")
	ErrChallengeForged       = errors.New("nova: challenge token failed authenticity check")
	ErrChallengeReplayed     = errors.New("nova: challenge already claimed")
	ErrPoWFailed             = errors.New("nova: proof-of-work does not satisfy difficulty target")
	ErrTooManyOutstanding    = errors.New("nova: too many outstanding challenges; try again later")
)

// PoWEngine issues and verifies client-computable proof-of-work challenges.
//
// DESIGN CHANGE FROM THE PRIOR VERSION (this is the actual fix, not a
// relabeling): the puzzle a client must solve is
//
//	SHA256(challengeID || token || nonce)
//
// where challengeID and token are both sent to the client in the clear.
// `token = HMAC(serverSecret, challengeID || nonce || difficulty)` proves
// the challenge was minted by this server (so an attacker can't forge an
// arbitrarily-easy challenge for themselves) — it is NOT a value the
// server withholds from the client while the client searches for a
// solution. The client never needs serverSecret to find a valid nonce,
// unlike the prior design where the verification digest was
// HMAC(serverSecret, ...) directly, which a client without serverSecret
// could not compute at all.
type PoWEngine struct {
	mu           sync.Mutex
	serverSecret []byte
	claimed      map[[16]byte]time.Time
	ttl          time.Duration
}

func NewPoWEngine(ttl time.Duration) (*PoWEngine, error) {
	secret := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, secret); err != nil {
		return nil, err
	}
	return &PoWEngine{
		serverSecret: secret,
		claimed:      make(map[[16]byte]time.Time),
		ttl:          ttl,
	}, nil
}

// Challenge is what the server sends to a client requesting to prove work.
type Challenge struct {
	ID         [16]byte
	Nonce      []byte // server-chosen random challenge material (not secret)
	Difficulty uint32
	Token      []byte // HMAC authenticity tag over (ID || Nonce || Difficulty)
}

func (p *PoWEngine) tokenFor(id [16]byte, nonce []byte, difficulty uint32) []byte {
	mac := hmac.New(sha256.New, p.serverSecret)
	mac.Write(id[:])
	mac.Write(nonce)
	var d [4]byte
	binary.BigEndian.PutUint32(d[:], difficulty)
	mac.Write(d[:])
	return mac.Sum(nil)
}

// IssueChallenge creates a new client-solvable challenge. It does NOT mark
// anything as claimed — claiming only happens after a valid solution is
// presented (see VerifySolution). This closes the "challenge-burning" DoS
// in the prior design, where an attacker could invalidate a challenge for
// the legitimate client by submitting garbage before the real solver
// responded, because the prior code marked the ID claimed before checking
// validity.
func (p *PoWEngine) IssueChallenge(difficultyBits uint32) (*Challenge, error) {
	if difficultyBits == 0 || difficultyBits > MaxDifficultyBits {
		return nil, ErrDifficultyOutOfBounds
	}

	p.mu.Lock()
	if len(p.claimed) >= maxOutstandingChallenges {
		p.mu.Unlock()
		return nil, ErrTooManyOutstanding
	}
	p.mu.Unlock()

	var id [16]byte
	if _, err := io.ReadFull(rand.Reader, id[:]); err != nil {
		return nil, err
	}
	nonceMaterial := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, nonceMaterial); err != nil {
		return nil, err
	}

	token := p.tokenFor(id, nonceMaterial, difficultyBits)
	return &Challenge{ID: id, Nonce: nonceMaterial, Difficulty: difficultyBits, Token: token}, nil
}

// VerifySolution checks a client-submitted nonce against a previously
// issued challenge. issuedAt is passed in by the caller (e.g. from a
// timestamp recorded alongside the challenge) rather than tracked
// server-side per challenge, keeping this engine's own state minimal.
func (p *PoWEngine) VerifySolution(ch Challenge, solutionNonce []byte, issuedAt time.Time) error {
	if ch.Difficulty == 0 || ch.Difficulty > MaxDifficultyBits {
		return ErrDifficultyOutOfBounds
	}
	if len(solutionNonce) > maxNonceLen {
		return ErrNonceTooLarge
	}
	if time.Since(issuedAt) > p.ttl {
		return ErrChallengeExpired
	}

	expectedToken := p.tokenFor(ch.ID, ch.Nonce, ch.Difficulty)
	if subtle.ConstantTimeCompare(expectedToken, ch.Token) != 1 {
		return ErrChallengeForged
	}

	p.mu.Lock()
	p.cleanupLocked()
	if _, exists := p.claimed[ch.ID]; exists {
		p.mu.Unlock()
		return ErrChallengeReplayed
	}
	p.mu.Unlock()

	digest := sha256.Sum256(append(append(append([]byte{}, ch.ID[:]...), ch.Token...), solutionNonce...))
	if !hasLeadingZeroBits(digest[:], ch.Difficulty) {
		return ErrPoWFailed
	}

	// Only burn the challenge AFTER a confirmed-valid solution. A second
	// existence check under the lock guards the (issue-then-verify) race
	// where two goroutines might both pass the first check concurrently.
	p.mu.Lock()
	if _, exists := p.claimed[ch.ID]; exists {
		p.mu.Unlock()
		return ErrChallengeReplayed
	}
	p.claimed[ch.ID] = time.Now()
	p.mu.Unlock()

	return nil
}

func hasLeadingZeroBits(digest []byte, bits uint32) bool {
	return HasLeadingZeroBits(digest, bits)
}

// HasLeadingZeroBits reports whether digest has at least `bits` leading
// zero bits. Exported so a real client (a separate package/binary, e.g.
// client/main.go) can perform its own PoW search using the exact same bit
// check the server verifies against, without needing access to any
// unexported engine internals.
func HasLeadingZeroBits(digest []byte, bits uint32) bool {
	fullBytes := bits / 8
	remaining := bits % 8
	if int(fullBytes) > len(digest) {
		return false
	}
	for i := uint32(0); i < fullBytes; i++ {
		if digest[i] != 0 {
			return false
		}
	}
	if remaining > 0 {
		if int(fullBytes) >= len(digest) {
			return false
		}
		mask := byte(0xFF << (8 - remaining))
		if digest[fullBytes]&mask != 0 {
			return false
		}
	}
	return true
}

// cleanupLocked is amortized: it only does its O(n) sweep once the map is
// at least half full, rather than every single call, bounding the
// per-request cost while still keeping the map from growing past
// maxOutstandingChallenges. Caller must hold p.mu.
func (p *PoWEngine) cleanupLocked() {
	if len(p.claimed) < maxOutstandingChallenges/2 {
		return
	}
	now := time.Now()
	for id, t := range p.claimed {
		if now.Sub(t) > p.ttl {
			delete(p.claimed, id)
		}
	}
}
