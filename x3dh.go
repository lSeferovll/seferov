package nova

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
)

const (
	LabelX3DHMaster     = "NOVA/1.5.3/X3DH/MASTER"
	LabelX3DHTranscript = "NOVA/1.5.3/X3DH/TRANSCRIPT"
)

// X3DHResult carries the derived master secret and the canonical transcript
// used to derive it, so both sides can independently confirm agreement
// (e.g. by comparing a hash of the transcript out of band).
type X3DHResult struct {
	MasterSecret [32]byte
	Transcript   []byte
	UsedOPK      bool
}

var (
	ErrInvalidBundle = errors.New("nova: invalid or unverifiable prekey bundle")
)

// canonicalTranscript builds a fixed, length-prefixed, unambiguous encoding
// of the handshake's public inputs. Length-prefixing every field is what
// prevents the classic "field concatenation ambiguity" bug (A||B||C vs
// A||BC being confusable when field boundaries aren't marked) flagged in
// the prior audit, and is what scripts/model_sync_guard.go checks the
// formal models' term order against.
func canonicalTranscript(label string, fields ...[]byte) []byte {
	buf := []byte(label)
	for _, f := range fields {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(f)))
		buf = append(buf, lenBuf[:]...)
		buf = append(buf, f...)
	}
	return buf
}

// InitiateX3DH runs the initiator (Alice) side of X3DH against a fetched
// PreKeyBundle.
//
// The CALLER MUST have already verified bundle.IdentityBindingSig (via
// IdentityKeyPair.VerifyBinding on a reconstructed identity, or directly
// with ed25519.Verify) and bundle.SPKSig (via VerifySignedPreKey), and
// pinned the responder's signing key via a TrustStore, BEFORE calling this
// function. This function performs key agreement only; it does not
// re-derive trust.
func InitiateX3DH(alice *IdentityKeyPair, bobIdentityDH *ecdh.PublicKey, spkPub *ecdh.PublicKey, opkID *uint32, opkPub *ecdh.PublicKey) (*X3DHResult, *ecdh.PublicKey, error) {
	if bobIdentityDH == nil || spkPub == nil {
		return nil, nil, ErrInvalidBundle
	}

	curve := ecdh.X25519()
	ek, err := curve.GenerateKey(rand.Reader) // ephemeral key
	if err != nil {
		return nil, nil, err
	}

	dh1, err := alice.DHPriv.ECDH(spkPub) // IK_A x SPK_B
	if err != nil {
		return nil, nil, err
	}
	dh2, err := ek.ECDH(bobIdentityDH) // EK_A x IK_B
	if err != nil {
		return nil, nil, err
	}
	dh3, err := ek.ECDH(spkPub) // EK_A x SPK_B
	if err != nil {
		return nil, nil, err
	}

	usedOPK := false
	var dh4 []byte
	fields := [][]byte{dh1, dh2, dh3}
	// NOTE: the two branches below spell out canonicalTranscript(...) calls
	// explicitly (dh1, dh2, dh3[, dh4]) rather than a single variadic
	// fields... spread, specifically so scripts/model_sync_guard.go can
	// extract the literal term order by name and compare it against the
	// ProVerif/Tamarin models' kdf_input3(dh1, dh2, dh3) calls. A
	// fields... spread would be shorter but opaque to that structural
	// check.
	var ikm []byte
	if opkPub != nil {
		dh4, err = ek.ECDH(opkPub) // EK_A x OPK_B
		if err != nil {
			return nil, nil, err
		}
		fields = append(fields, dh4)
		usedOPK = true
		ikm = canonicalTranscript(LabelX3DHMaster, dh1, dh2, dh3, dh4)
	} else {
		ikm = canonicalTranscript(LabelX3DHMaster, dh1, dh2, dh3)
	}

	var opkIDBytes [4]byte
	if opkID != nil {
		binary.BigEndian.PutUint32(opkIDBytes[:], *opkID)
	}
	transcript := canonicalTranscript(
		LabelX3DHTranscript,
		alice.DHPub.Bytes(),
		bobIdentityDH.Bytes(),
		ek.PublicKey().Bytes(),
		spkPub.Bytes(),
		opkIDBytes[:],
	)

	master := hkdf(nil, ikm, transcript, 32)
	var out X3DHResult
	copy(out.MasterSecret[:], master)
	out.Transcript = transcript
	out.UsedOPK = usedOPK

	for _, f := range fields {
		Zeroize(f)
	}
	Zeroize(ikm)
	Zeroize(master)

	return &out, ek.PublicKey(), nil
}

// RespondX3DH runs the responder (Bob) side. spk/opk are Bob's own private
// prekeys. The caller MUST have already called OPKStore.Consume for opkID
// (if present) before calling this function, so the same OPK cannot be
// used twice — this function only performs the DH computation with
// whatever private key material it is handed.
func RespondX3DH(bob *IdentityKeyPair, spk *SignedPreKey, opk *OneTimePreKey,
	aliceIdentityDH *ecdh.PublicKey, ekA *ecdh.PublicKey) (*X3DHResult, error) {

	if spk == nil || aliceIdentityDH == nil || ekA == nil {
		return nil, ErrInvalidBundle
	}

	dh1, err := spk.Priv.ECDH(aliceIdentityDH) // SPK_B x IK_A
	if err != nil {
		return nil, err
	}
	dh2, err := bob.DHPriv.ECDH(ekA) // IK_B x EK_A
	if err != nil {
		return nil, err
	}
	dh3, err := spk.Priv.ECDH(ekA) // SPK_B x EK_A
	if err != nil {
		return nil, err
	}

	usedOPK := false
	fields := [][]byte{dh1, dh2, dh3}
	var opkIDBytes [4]byte
	var ikm []byte
	if opk != nil {
		dh4, err := opk.Priv.ECDH(ekA) // OPK_B x EK_A
		if err != nil {
			return nil, err
		}
		fields = append(fields, dh4)
		usedOPK = true
		binary.BigEndian.PutUint32(opkIDBytes[:], opk.ID)
		ikm = canonicalTranscript(LabelX3DHMaster, dh1, dh2, dh3, dh4)
	} else {
		ikm = canonicalTranscript(LabelX3DHMaster, dh1, dh2, dh3)
	}
	transcript := canonicalTranscript(
		LabelX3DHTranscript,
		aliceIdentityDH.Bytes(),
		bob.DHPub.Bytes(),
		ekA.Bytes(),
		spk.Pub.Bytes(),
		opkIDBytes[:],
	)

	master := hkdf(nil, ikm, transcript, 32)
	var out X3DHResult
	copy(out.MasterSecret[:], master)
	out.Transcript = transcript
	out.UsedOPK = usedOPK

	for _, f := range fields {
		Zeroize(f)
	}
	Zeroize(ikm)
	Zeroize(master)

	return &out, nil
}
