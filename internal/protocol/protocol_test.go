package protocol

import (
	"bytes"
	"testing"
)

func TestPadUsesKnownBucketAndRoundTrips(t *testing.T) {
	in := []byte("hello")
	out, err := Pad(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != paddingBuckets[0] {
		t.Fatalf("unexpected bucket size: %d", len(out))
	}
	got, err := Unpad(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, in) {
		t.Fatalf("got %q", got)
	}
}

func TestUnpadRejectsNonBucketLength(t *testing.T) {
	padded := make([]byte, 100)
	padded[3] = 1
	if _, err := Unpad(padded); err != ErrInvalidPadding {
		t.Fatalf("expected ErrInvalidPadding, got %v", err)
	}
}

func TestEncodeDecodePaddedEnvelope(t *testing.T) {
	want := Envelope{Type: MsgCover}
	raw, err := EncodePadded(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodePadded(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != want.Type {
		t.Fatalf("got type %q", got.Type)
	}
}
