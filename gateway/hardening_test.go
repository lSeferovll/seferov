package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestValidatePeerID(t *testing.T) {
	if err := validatePeerID("alice-1"); err != nil {
		t.Fatal(err)
	}
	if err := validatePeerID(""); err == nil {
		t.Fatal("empty peer id accepted")
	}
	if err := validatePeerID("bad\npeer"); err == nil {
		t.Fatal("control character accepted")
	}
}

func TestValidateBundleRejectsWrongLengths(t *testing.T) {
	b := PublicBundle{
		IdentitySigPub:     make([]byte, ed25519.PublicKeySize),
		IdentityDHPub:      make([]byte, 32),
		IdentityBindingSig: make([]byte, ed25519.SignatureSize),
		SPKPub:             make([]byte, 32),
		SPKSig:             make([]byte, ed25519.SignatureSize),
	}
	if err := validateBundle(b); err != nil {
		t.Fatal(err)
	}
	b.SPKPub = make([]byte, 31)
	if err := validateBundle(b); err == nil {
		t.Fatal("invalid SPK accepted")
	}
}

func TestValidateBundleAcceptsRealKeyLengths(t *testing.T) {
	dh, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sigPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := PublicBundle{
		IdentitySigPub:     sigPub,
		IdentityDHPub:      dh.PublicKey().Bytes(),
		IdentityBindingSig: make([]byte, ed25519.SignatureSize),
		SPKPub:             dh.PublicKey().Bytes(),
		SPKSig:             make([]byte, ed25519.SignatureSize),
	}
	if err := validateBundle(b); err != nil {
		t.Fatal(err)
	}
}
