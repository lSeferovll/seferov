package nova

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func genRatchetKeyPair(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	return priv
}

func TestRatchetBasicRoundTrip(t *testing.T) {
	var master [32]byte
	for i := range master {
		master[i] = byte(i)
	}
	bobPriv := genRatchetKeyPair(t)

	alice, err := InitRatchetSender(master, bobPriv.PublicKey())
	if err != nil {
		t.Fatalf("alice init: %v", err)
	}
	bob, err := InitRatchetReceiver(master, bobPriv)
	if err != nil {
		t.Fatalf("bob init: %v", err)
	}

	header, ct, err := alice.Encrypt([]byte("hello bob"), nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	pt, err := bob.Decrypt(header, ct, nil)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(pt, []byte("hello bob")) {
		t.Fatalf("got %q", pt)
	}
}

func TestRatchetMultiMessageInOrder(t *testing.T) {
	var master [32]byte
	bobPriv := genRatchetKeyPair(t)
	alice, _ := InitRatchetSender(master, bobPriv.PublicKey())
	bob, _ := InitRatchetReceiver(master, bobPriv)

	for i := 0; i < 20; i++ {
		h, ct, err := alice.Encrypt([]byte{byte(i)}, nil)
		if err != nil {
			t.Fatalf("encrypt %d: %v", i, err)
		}
		pt, err := bob.Decrypt(h, ct, nil)
		if err != nil {
			t.Fatalf("decrypt %d: %v", i, err)
		}
		if pt[0] != byte(i) {
			t.Fatalf("message %d: got %d", i, pt[0])
		}
	}
}

func TestRatchetOutOfOrderDelivery(t *testing.T) {
	var master [32]byte
	for i := range master {
		master[i] = byte(i + 1)
	}
	bobPriv := genRatchetKeyPair(t)
	alice, _ := InitRatchetSender(master, bobPriv.PublicKey())
	bob, _ := InitRatchetReceiver(master, bobPriv)

	type msg struct {
		header RatchetHeader
		ct     []byte
	}
	var sent []msg
	for i := 0; i < 5; i++ {
		h, ct, err := alice.Encrypt([]byte{byte(i)}, nil)
		if err != nil {
			t.Fatalf("encrypt %d: %v", i, err)
		}
		sent = append(sent, msg{h, ct})
	}

	// Deliver out of order to exercise the skipped-key store.
	order := []int{4, 0, 3, 1, 2}
	for _, idx := range order {
		pt, err := bob.Decrypt(sent[idx].header, sent[idx].ct, nil)
		if err != nil {
			t.Fatalf("decrypt idx %d: %v", idx, err)
		}
		if pt[0] != byte(idx) {
			t.Fatalf("wrong plaintext for idx %d: got %d", idx, pt[0])
		}
	}
}

func TestRatchetRejectsExcessiveSkip(t *testing.T) {
	var master [32]byte
	bobPriv := genRatchetKeyPair(t)
	alice, _ := InitRatchetSender(master, bobPriv.PublicKey())
	bob, _ := InitRatchetReceiver(master, bobPriv)

	var lastHeader RatchetHeader
	var lastCt []byte
	for i := 0; i < MaxSkip+5; i++ {
		h, ct, err := alice.Encrypt([]byte("x"), nil)
		if err != nil {
			t.Fatalf("encrypt %d: %v", i, err)
		}
		lastHeader, lastCt = h, ct
	}
	if _, err := bob.Decrypt(lastHeader, lastCt, nil); err != ErrTooManySkippedMessages {
		t.Fatalf("expected ErrTooManySkippedMessages, got %v", err)
	}
}

func TestRatchetDHTurnBothDirections(t *testing.T) {
	var master [32]byte
	bobPriv := genRatchetKeyPair(t)
	alice, _ := InitRatchetSender(master, bobPriv.PublicKey())
	bob, _ := InitRatchetReceiver(master, bobPriv)

	// Alice -> Bob
	h1, ct1, _ := alice.Encrypt([]byte("a1"), nil)
	if _, err := bob.Decrypt(h1, ct1, nil); err != nil {
		t.Fatalf("bob decrypt a1: %v", err)
	}

	// Bob -> Alice (this forces a DH ratchet turn on Alice's side, since
	// this is the first message using Bob's own fresh ratchet key)
	h2, ct2, err := bob.Encrypt([]byte("b1"), nil)
	if err != nil {
		t.Fatalf("bob encrypt: %v", err)
	}
	pt2, err := alice.Decrypt(h2, ct2, nil)
	if err != nil {
		t.Fatalf("alice decrypt b1: %v", err)
	}
	if !bytes.Equal(pt2, []byte("b1")) {
		t.Fatalf("got %q", pt2)
	}

	// Alice -> Bob again, now on the ratcheted chain
	h3, ct3, _ := alice.Encrypt([]byte("a2"), nil)
	pt3, err := bob.Decrypt(h3, ct3, nil)
	if err != nil {
		t.Fatalf("bob decrypt a2: %v", err)
	}
	if !bytes.Equal(pt3, []byte("a2")) {
		t.Fatalf("got %q", pt3)
	}
}

func TestRatchetTamperedCiphertextRejected(t *testing.T) {
	var master [32]byte
	bobPriv := genRatchetKeyPair(t)
	alice, _ := InitRatchetSender(master, bobPriv.PublicKey())
	bob, _ := InitRatchetReceiver(master, bobPriv)

	h, ct, _ := alice.Encrypt([]byte("hello"), nil)
	tampered := append([]byte{}, ct...)
	tampered[0] ^= 0xFF

	if _, err := bob.Decrypt(h, tampered, nil); err != ErrDecryptFailed {
		t.Fatalf("expected ErrDecryptFailed, got %v", err)
	}
}
