package nova

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
)

// LabelSPKBinding is the domain-separation prefix for signed-prekey
// signatures.
const LabelSPKBinding = "NOVA/1.5.3/SPK/BINDING"

// SignedPreKey is a medium-term X25519 keypair, signed by the owner's
// long-term Ed25519 identity key so a fetcher can verify it actually came
// from that identity.
type SignedPreKey struct {
	ID   uint32
	Priv *ecdh.PrivateKey
	Pub  *ecdh.PublicKey
	Sig  []byte // Ed25519 signature over Pub, made with the owning identity's SigPriv
}

func GenerateSignedPreKey(id uint32, identity *IdentityKeyPair) (*SignedPreKey, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey()
	payload := append([]byte(LabelSPKBinding), pub.Bytes()...)
	sig := ed25519.Sign(identity.SigPriv, payload)
	return &SignedPreKey{ID: id, Priv: priv, Pub: pub, Sig: sig}, nil
}

func VerifySignedPreKey(spkPub *ecdh.PublicKey, sig []byte, identitySigPub ed25519.PublicKey) bool {
	payload := append([]byte(LabelSPKBinding), spkPub.Bytes()...)
	return ed25519.Verify(identitySigPub, payload, sig)
}

// OneTimePreKey is a single-use X25519 keypair.
type OneTimePreKey struct {
	ID   uint32
	Priv *ecdh.PrivateKey
	Pub  *ecdh.PublicKey
}

func GenerateOneTimePreKey(id uint32) (*OneTimePreKey, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &OneTimePreKey{ID: id, Priv: priv, Pub: priv.PublicKey()}, nil
}

// ErrOPKNotFound is returned when an OPK id does not exist or was already
// consumed.
var ErrOPKNotFound = errors.New("nova: one-time prekey not found or already consumed")

// OPKStore is a thread-safe, SINGLE-PROCESS, single-use prekey store.
//
// UNRESOLVED LIMITATION (carried over honestly from the prior audit, not
// papered over): a mutex only guarantees atomicity within one process's
// memory. If this service is horizontally scaled across multiple nodes,
// each node's OPKStore is independent, and the SAME opk id could be
// consumed once per node — this struct alone does NOT prevent replay in a
// multi-node deployment. For horizontal scale you must either:
//  1. pin OPK ownership to a single node/shard for the lifetime of a
//     handshake (e.g. consistent hashing on OPK id), or
//  2. replace this store with a distributed atomic primitive: Redis
//     SETNX / a Lua script, a SQL "DELETE ... RETURNING" in one
//     transaction, or etcd compare-and-swap.
//
// Track this as an explicit pre-production task; it is not something a Go
// mutex can fix.
type OPKStore struct {
	mu    sync.Mutex
	store map[uint32]*OneTimePreKey
}

func NewOPKStore() *OPKStore {
	return &OPKStore{store: make(map[uint32]*OneTimePreKey)}
}

func (s *OPKStore) Add(opk *OneTimePreKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store[opk.ID] = opk
}

// Consume atomically looks up and removes an OPK, preventing reuse within
// this process.
func (s *OPKStore) Consume(id uint32) (*OneTimePreKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	opk, ok := s.store[id]
	if !ok {
		return nil, ErrOPKNotFound
	}
	delete(s.store, id)
	return opk, nil
}

func (s *OPKStore) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.store)
}
