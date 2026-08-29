package nova

import "testing"

func TestX3DHAgreementWithOPK(t *testing.T) {
	bob, err := GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("bob identity: %v", err)
	}
	if !bob.VerifyBinding() {
		t.Fatal("bob identity binding invalid")
	}

	spk, err := GenerateSignedPreKey(1, bob)
	if err != nil {
		t.Fatalf("spk: %v", err)
	}
	if !VerifySignedPreKey(spk.Pub, spk.Sig, bob.SigPub) {
		t.Fatal("spk signature invalid")
	}

	opk, err := GenerateOneTimePreKey(1)
	if err != nil {
		t.Fatalf("opk: %v", err)
	}

	alice, err := GenerateIdentityKeyPair()
	if err != nil {
		t.Fatalf("alice identity: %v", err)
	}

	opkID := opk.ID
	aliceResult, ekA, err := InitiateX3DH(alice, bob.DHPub, spk.Pub, &opkID, opk.Pub)
	if err != nil {
		t.Fatalf("alice x3dh: %v", err)
	}

	bobResult, err := RespondX3DH(bob, spk, opk, alice.DHPub, ekA)
	if err != nil {
		t.Fatalf("bob x3dh: %v", err)
	}

	if aliceResult.MasterSecret != bobResult.MasterSecret {
		t.Fatal("Alice and Bob derived DIFFERENT master secrets")
	}
	if string(aliceResult.Transcript) != string(bobResult.Transcript) {
		t.Fatal("transcripts differ between Alice and Bob")
	}
	if !aliceResult.UsedOPK || !bobResult.UsedOPK {
		t.Fatal("expected UsedOPK to be true on both sides")
	}
}

func TestX3DHAgreementWithoutOPK(t *testing.T) {
	bob, _ := GenerateIdentityKeyPair()
	spk, _ := GenerateSignedPreKey(1, bob)
	alice, _ := GenerateIdentityKeyPair()

	aliceResult, ekA, err := InitiateX3DH(alice, bob.DHPub, spk.Pub, nil, nil)
	if err != nil {
		t.Fatalf("alice x3dh: %v", err)
	}
	bobResult, err := RespondX3DH(bob, spk, nil, alice.DHPub, ekA)
	if err != nil {
		t.Fatalf("bob x3dh: %v", err)
	}
	if aliceResult.MasterSecret != bobResult.MasterSecret {
		t.Fatal("master secrets differ without an OPK")
	}
	if aliceResult.UsedOPK || bobResult.UsedOPK {
		t.Fatal("UsedOPK should be false when no OPK was used")
	}
}

func TestX3DHDifferentSessionsDeriveDifferentSecrets(t *testing.T) {
	bob, _ := GenerateIdentityKeyPair()
	spk, _ := GenerateSignedPreKey(1, bob)
	alice, _ := GenerateIdentityKeyPair()

	r1, _, err := InitiateX3DH(alice, bob.DHPub, spk.Pub, nil, nil)
	if err != nil {
		t.Fatalf("session 1: %v", err)
	}
	r2, _, err := InitiateX3DH(alice, bob.DHPub, spk.Pub, nil, nil)
	if err != nil {
		t.Fatalf("session 2: %v", err)
	}
	// Fresh ephemeral key per session must produce a fresh master secret,
	// even against the same static bundle.
	if r1.MasterSecret == r2.MasterSecret {
		t.Fatal("two independent handshakes against the same bundle produced the same master secret")
	}
}
