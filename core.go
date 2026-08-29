// Package nova implements the Nova secure-messaging protocol primitives:
// identity keys with binding signatures, signed and one-time prekeys, X3DH
// key agreement, a Double Ratchet with bounded skipped-key storage, and a
// client-solvable proof-of-work challenge engine.
//
// STATUS: audit-candidate. This revision fixes the concrete defects found in
// the prior audit (broken imports, a PoW puzzle the client could not
// actually solve, a challenge-burning DoS, vacuous formal models, a
// JavaScript syntax error, and weak concurrency tests). It has NOT been
// independently security-audited. See KNOWN_LIMITATIONS.md for what
// remains open, and do not deploy without a real external review.
package nova

// Zeroize overwrites b with zero bytes. This is a BEST-EFFORT measure only:
// Go's garbage collector, compiler optimizations, and any copies made
// before this call (e.g. by append, slicing, or string conversion) are not
// accounted for. Treat this as reducing the window a secret sits in memory,
// not as a cryptographic erasure guarantee.
func Zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
