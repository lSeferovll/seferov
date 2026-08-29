package nova

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

const (
	LabelRatchetRoot  = "NOVA/1.5.3/RATCHET/ROOT"
	LabelRatchetChain = "NOVA/1.5.3/RATCHET/CHAIN"

	// MaxSkip bounds how many message keys will be derived-and-stored ahead
	// of the current chain position in a single call, preventing an
	// attacker from forcing unbounded work/memory via a huge counter gap.
	MaxSkip = 1000
	// MaxSkippedKeys bounds total retained skipped keys across all chains
	// for one ratchet state.
	MaxSkippedKeys = 2000
)

var (
	ErrTooManySkippedMessages = errors.New("nova: message counter gap exceeds MaxSkip")
	ErrSkippedKeyStoreFull    = errors.New("nova: skipped message key store is full")
	ErrDecryptFailed          = errors.New("nova: AEAD decryption failed (wrong key, corrupted, or replayed message)")
	ErrCounterExhausted       = errors.New("nova: chain counter exhausted")
)

type skippedKeyID struct {
	dhPub string
	n     uint64
}

// DoubleRatchetState implements a Signal-style Double Ratchet: a DH ratchet
// that rotates root/chain keys on every direction change, a symmetric KDF
// chain within each direction, and a bounded skipped-key store for
// out-of-order delivery. This replaces the prior version, whose only real
// content was an integer send counter — it was not a Double Ratchet.
type DoubleRatchetState struct {
	mu sync.Mutex

	rootKey [32]byte

	dhSelf    *ecdh.PrivateKey
	dhSelfPub *ecdh.PublicKey
	dhRemote  *ecdh.PublicKey

	sendChainKey  [32]byte
	sendCount     uint64
	prevSendCount uint64

	recvChainKey  [32]byte
	recvCount     uint64
	haveRecvChain bool

	skipped map[skippedKeyID][32]byte
}

// InitRatchetSender initializes ratchet state for the party who completed
// X3DH as the initiator (Alice), performing the first DH ratchet step
// toward the responder's initial ratchet public key (conventionally the
// responder's signed prekey).
func InitRatchetSender(masterSecret [32]byte, remoteRatchetPub *ecdh.PublicKey) (*DoubleRatchetState, error) {
	dhSelf, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dhOut, err := dhSelf.ECDH(remoteRatchetPub)
	if err != nil {
		return nil, err
	}
	root, chain := kdfRootChain(masterSecret[:], dhOut)

	st := &DoubleRatchetState{
		dhSelf:    dhSelf,
		dhSelfPub: dhSelf.PublicKey(),
		dhRemote:  remoteRatchetPub,
		skipped:   make(map[skippedKeyID][32]byte),
	}
	copy(st.rootKey[:], root)
	copy(st.sendChainKey[:], chain)
	Zeroize(dhOut)
	Zeroize(root)
	Zeroize(chain)
	return st, nil
}

// InitRatchetReceiver initializes ratchet state for the party who completed
// X3DH as the responder (Bob). myRatchetPriv is the private half of the key
// already published to Alice (e.g. the signed prekey) — Bob does not
// perform a DH ratchet step until Alice's first message arrives with her
// ratchet public key.
func InitRatchetReceiver(masterSecret [32]byte, myRatchetPriv *ecdh.PrivateKey) (*DoubleRatchetState, error) {
	st := &DoubleRatchetState{
		dhSelf:    myRatchetPriv,
		dhSelfPub: myRatchetPriv.PublicKey(),
		skipped:   make(map[skippedKeyID][32]byte),
	}
	copy(st.rootKey[:], masterSecret[:])
	return st, nil
}

func kdfRootChain(rootKey, dhOut []byte) (newRoot, chainKey []byte) {
	out := hkdf(rootKey, dhOut, []byte(LabelRatchetRoot), 64)
	return out[:32], out[32:]
}

func kdfChainStep(chainKey [32]byte) (nextChainKey, msgKey [32]byte) {
	m1 := hmac.New(sha256.New, chainKey[:])
	m1.Write([]byte(LabelRatchetChain + "/next"))
	copy(nextChainKey[:], m1.Sum(nil))

	m2 := hmac.New(sha256.New, chainKey[:])
	m2.Write([]byte(LabelRatchetChain + "/msg"))
	copy(msgKey[:], m2.Sum(nil))
	return
}

// RatchetHeader carries the fields the receiver needs to locate/derive the
// matching message key.
type RatchetHeader struct {
	DHPub []byte
	PN    uint64 // length of the previous sending chain, for skip accounting
	N     uint64 // index within the current sending chain
}

func (h RatchetHeader) encode() []byte {
	var pnB, nB [8]byte
	binary.BigEndian.PutUint64(pnB[:], h.PN)
	binary.BigEndian.PutUint64(nB[:], h.N)
	buf := make([]byte, 0, len(h.DHPub)+16)
	buf = append(buf, h.DHPub...)
	buf = append(buf, pnB[:]...)
	buf = append(buf, nB[:]...)
	return buf
}

// Encrypt advances the sending chain by one step and encrypts plaintext
// with AES-256-GCM under the resulting message key, binding the header and
// any caller-supplied AAD into the AEAD tag.
func (dr *DoubleRatchetState) Encrypt(plaintext, aad []byte) (RatchetHeader, []byte, error) {
	dr.mu.Lock()
	defer dr.mu.Unlock()

	if dr.sendCount == ^uint64(0) {
		return RatchetHeader{}, nil, ErrCounterExhausted
	}

	nextChain, msgKey := kdfChainStep(dr.sendChainKey)
	header := RatchetHeader{DHPub: dr.dhSelfPub.Bytes(), PN: dr.prevSendCount, N: dr.sendCount}
	dr.sendChainKey = nextChain
	dr.sendCount++

	ct, err := aeadSeal(msgKey, header.encode(), plaintext, aad)
	Zeroize(msgKey[:])
	if err != nil {
		return RatchetHeader{}, nil, err
	}
	return header, ct, nil
}

// Decrypt processes an incoming message: it first checks the bounded
// skipped-key store (for out-of-order delivery), then performs a DH
// ratchet step if the header carries a new remote public key, then derives
// (and, if needed, skips ahead through) the receiving chain to the right
// message key.
func (dr *DoubleRatchetState) Decrypt(header RatchetHeader, ciphertext, aad []byte) ([]byte, error) {
	dr.mu.Lock()
	defer dr.mu.Unlock()

	remoteKeyStr := string(header.DHPub)

	if mk, ok := dr.skipped[skippedKeyID{dhPub: remoteKeyStr, n: header.N}]; ok {
		delete(dr.skipped, skippedKeyID{dhPub: remoteKeyStr, n: header.N})
		pt, err := aeadOpen(mk, header.encode(), ciphertext, aad)
		Zeroize(mk[:])
		if err != nil {
			return nil, ErrDecryptFailed
		}
		return pt, nil
	}

	newRemote := dr.dhRemote == nil || string(dr.dhRemote.Bytes()) != remoteKeyStr
	if newRemote {
		if err := dr.skipMessageKeys(remoteRefForOldChain(dr), dr.recvCount, header.PN); err != nil {
			return nil, err
		}
		if err := dr.dhRatchetStep(header.DHPub); err != nil {
			return nil, err
		}
	}

	if err := dr.skipMessageKeys(remoteKeyStr, dr.recvCount, header.N); err != nil {
		return nil, err
	}

	nextChain, msgKey := kdfChainStep(dr.recvChainKey)
	pt, err := aeadOpen(msgKey, header.encode(), ciphertext, aad)
	if err != nil {
		Zeroize(msgKey[:])
		return nil, ErrDecryptFailed
	}
	dr.recvChainKey = nextChain
	dr.recvCount = header.N + 1
	Zeroize(msgKey[:])
	return pt, nil
}

func remoteRefForOldChain(dr *DoubleRatchetState) string {
	if dr.dhRemote == nil {
		return ""
	}
	return string(dr.dhRemote.Bytes())
}

// skipMessageKeys derives and stores message keys for counters [from, upTo)
// on the CURRENT receiving chain, bounded by MaxSkip per call and
// MaxSkippedKeys in total — this is what prevents an attacker from
// exhausting memory via a huge header.N/header.PN gap (unbounded skipping
// was not addressed at all in the prior stream/window logic for the JS
// side, and had no equivalent guard here either).
func (dr *DoubleRatchetState) skipMessageKeys(remoteKeyStr string, from, upTo uint64) error {
	if !dr.haveRecvChain {
		return nil // no receiving chain established yet; nothing to skip
	}
	if upTo < from {
		return nil
	}
	if upTo-from > MaxSkip {
		return ErrTooManySkippedMessages
	}
	for n := from; n < upTo; n++ {
		if len(dr.skipped) >= MaxSkippedKeys {
			return ErrSkippedKeyStoreFull
		}
		nextChain, msgKey := kdfChainStep(dr.recvChainKey)
		dr.skipped[skippedKeyID{dhPub: remoteKeyStr, n: n}] = msgKey
		dr.recvChainKey = nextChain
	}
	dr.recvCount = upTo
	return nil
}

func (dr *DoubleRatchetState) dhRatchetStep(remotePubBytes []byte) error {
	remotePub, err := ecdh.X25519().NewPublicKey(remotePubBytes)
	if err != nil {
		return err
	}

	dr.prevSendCount = dr.sendCount
	dr.sendCount = 0
	dr.recvCount = 0

	// Receiving-side update, using our existing ratchet private key against
	// the peer's new public key.
	dhOut, err := dr.dhSelf.ECDH(remotePub)
	if err != nil {
		return err
	}
	root, recvChain := kdfRootChain(dr.rootKey[:], dhOut)
	copy(dr.rootKey[:], root)
	copy(dr.recvChainKey[:], recvChain)
	dr.haveRecvChain = true
	dr.dhRemote = remotePub
	Zeroize(dhOut)
	Zeroize(root)
	Zeroize(recvChain)

	// Sending-side update: generate a fresh ratchet keypair of our own and
	// derive the new sending chain from it, so we never reuse a ratchet
	// private key across DH turns.
	newSelf, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	dhOut2, err := newSelf.ECDH(remotePub)
	if err != nil {
		return err
	}
	root2, sendChain := kdfRootChain(dr.rootKey[:], dhOut2)
	copy(dr.rootKey[:], root2)
	copy(dr.sendChainKey[:], sendChain)
	dr.dhSelf = newSelf
	dr.dhSelfPub = newSelf.PublicKey()
	Zeroize(dhOut2)
	Zeroize(root2)
	Zeroize(sendChain)

	return nil
}

func aeadSeal(key [32]byte, headerBytes, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	fullAAD := append(append([]byte{}, headerBytes...), aad...)
	return gcm.Seal(nonce, nonce, plaintext, fullAAD), nil
}

func aeadOpen(key [32]byte, headerBytes, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, errors.New("nova: ciphertext shorter than nonce size")
	}
	nonce, ct := ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():]
	fullAAD := append(append([]byte{}, headerBytes...), aad...)
	return gcm.Open(nil, nonce, ct, fullAAD)
}
