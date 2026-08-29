package nova

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"sync"
)

// LabelIDBinding is the domain-separation prefix for identity binding
// signatures.
const LabelIDBinding = "NOVA/1.5.3/ID/BINDING"

// IdentityKeyPair holds the long-term signing (Ed25519) and DH (X25519)
// identity keys for one principal.
type IdentityKeyPair struct {
	SigPriv ed25519.PrivateKey // fixed: was the invalid type "ed25519.Privatekey"
	SigPub  ed25519.PublicKey
	DHPriv  *ecdh.PrivateKey
	DHPub   *ecdh.PublicKey

	// BindingSig proves the same private-key holder controls both SigPub
	// and DHPub. See the warning on VerifyBinding: this is key-consistency,
	// not real-world identity authenticity.
	BindingSig []byte
}

// GenerateIdentityKeyPair creates a fresh identity and signs the DH key
// with the signing key.
func GenerateIdentityKeyPair() (*IdentityKeyPair, error) {
	sigPub, sigPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dhPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dhPub := dhPriv.PublicKey()
	sig := ed25519.Sign(sigPriv, bindingPayload(dhPub))
	return &IdentityKeyPair{
		SigPriv:    sigPriv,
		SigPub:     sigPub,
		DHPriv:     dhPriv,
		DHPub:      dhPub,
		BindingSig: sig,
	}, nil
}

func bindingPayload(dhPub *ecdh.PublicKey) []byte {
	return append([]byte(LabelIDBinding), dhPub.Bytes()...)
}

// VerifyIdentityBinding is the exported, standalone form of VerifyBinding,
// for callers that only have raw fetched bytes (e.g. a client that just
// received a peer's PublicBundle over the wire) rather than a fully
// populated local IdentityKeyPair struct. Both gateway/main.go and
// client/main.go should call this on every fetched peer bundle before
// using it — a bundle whose IdentityBindingSig doesn't verify must be
// rejected outright, the same way an unverified SPK signature is.
func VerifyIdentityBinding(sigPub ed25519.PublicKey, dhPub *ecdh.PublicKey, bindingSig []byte) bool {
	if len(sigPub) != ed25519.PublicKeySize || len(bindingSig) == 0 || dhPub == nil {
		return false
	}
	return ed25519.Verify(sigPub, bindingPayload(dhPub), bindingSig)
}

// VerifyBinding checks that BindingSig is a valid Ed25519 signature over
// DHPub made with the private key matching SigPub.
//
// IMPORTANT (unresolved by cryptography alone, documented rather than
// papered over): this only proves key *consistency* — that a single
// private-key holder controls both SigPub and DHPub. It does NOT prove
// SigPub belongs to a specific real-world identity ("Bob"). An attacker can
// generate their own Ed25519+X25519 pair and a perfectly valid binding
// signature over it. Real-world identity authenticity requires a separate
// trust mechanism — see TrustStore below for a minimal trust-on-first-use
// (TOFU) layer, or integrate a directory/PKI service.
func (ik *IdentityKeyPair) VerifyBinding() bool {
	if len(ik.SigPub) != ed25519.PublicKeySize || len(ik.BindingSig) == 0 || ik.DHPub == nil {
		return false
	}
	return ed25519.Verify(ik.SigPub, bindingPayload(ik.DHPub), ik.BindingSig)
}

// ErrIdentityKeyChanged is returned by TrustStore.TrustOnFirstUse when a
// peer's pinned signing key no longer matches what was previously seen.
var ErrIdentityKeyChanged = errors.New("nova: peer signing key changed since last pin")

// TrustStore implements trust-on-first-use (TOFU) pinning of remote
// identity signing keys, keyed by a stable application-level peer
// identifier (e.g. a username or account ID that the server itself is
// trusted to bind consistently). This mitigates — but does not fully
// solve — the identity-authenticity gap noted on VerifyBinding: once
// pinned, a changed signing key is detected and rejected unless the
// application explicitly re-trusts it (e.g. after out-of-band fingerprint
// verification, or a "safety number changed" flow like Signal's).
type TrustStore struct {
	mu     sync.RWMutex
	pinned map[string]ed25519.PublicKey
}

func NewTrustStore() *TrustStore {
	return &TrustStore{pinned: make(map[string]ed25519.PublicKey)}
}

// TrustOnFirstUse pins peerID -> sigPub if this is the first time peerID
// has been seen, or verifies sigPub matches the existing pin. Returns
// ErrIdentityKeyChanged if the key differs from a prior pin — the caller
// (application layer) decides how to handle that (warn the user, block,
// require re-verification, etc.); this function will not silently accept
// a changed key.
func (t *TrustStore) TrustOnFirstUse(peerID string, sigPub ed25519.PublicKey) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	existing, ok := t.pinned[peerID]
	if !ok {
		cp := make(ed25519.PublicKey, len(sigPub))
		copy(cp, sigPub)
		t.pinned[peerID] = cp
		return nil
	}
	if subtle.ConstantTimeCompare(existing, sigPub) != 1 {
		return ErrIdentityKeyChanged
	}
	return nil
}

// ExplicitlyRetrust overwrites a pin, e.g. after the application has
// verified a changed key out-of-band (fingerprint comparison, QR scan,
// etc.). This function does not itself perform any verification — it is
// the application's responsibility to have done so before calling it.
func (t *TrustStore) ExplicitlyRetrust(peerID string, sigPub ed25519.PublicKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cp := make(ed25519.PublicKey, len(sigPub))
	copy(cp, sigPub)
	t.pinned[peerID] = cp
}
