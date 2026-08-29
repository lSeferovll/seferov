// Package protocol defines the message envelope used between nova-client
// and nova-gateway, and the fixed-size padding scheme used to reduce
// (not eliminate) traffic-analysis signal from on-wire message sizes.
package protocol

import (
	"crypto/rand"
	"encoding/json"
	"errors"
)

type MsgType string

const (
	MsgHello         MsgType = "HELLO"
	MsgPoWChallenge  MsgType = "POW_CHALLENGE"
	MsgPoWSolution   MsgType = "POW_SOLUTION"
	MsgPublishBundle MsgType = "PUBLISH_BUNDLE"
	MsgPublishOPKs   MsgType = "PUBLISH_OPKS"
	MsgFetchBundle   MsgType = "FETCH_BUNDLE"
	MsgBundle        MsgType = "BUNDLE"
	MsgX3DHInit      MsgType = "X3DH_INIT"
	MsgRatchet       MsgType = "RATCHET_MSG"
	MsgCover         MsgType = "COVER"
	MsgError         MsgType = "ERROR"
)

// Envelope is the outer shape of every message, before padding is applied.
type Envelope struct {
	Type    MsgType         `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// --- Traffic-analysis mitigation: fixed-size padding buckets ---------------
//
// HONEST SCOPE, stated plainly rather than implied: padding to fixed
// buckets stops a passive observer from reading exact plaintext-adjacent
// lengths off the wire (e.g. telling a "yes" reply from a "no" reply by
// ciphertext size), and cover traffic (gateway/main.go's coverTrafficLoop,
// client's equivalent) stops the crudest idle-vs-active timing signal.
// NEITHER of these defeats a global passive adversary doing long-term
// statistical flow correlation (packet-count/duration intersection
// attacks across many observed sessions) — that remains a genuinely open
// problem in anonymous-communication research; Tor itself does not fully
// solve it either. This raises the cost of casual traffic analysis. It
// does not eliminate the "who talks to whom, roughly when, roughly how
// much" signal against a well-resourced adversary who can observe traffic
// at both the sender's and recipient's Tor guard/entry points over a long
// window.
var paddingBuckets = []int{512, 2048, 8192, 32768, 131072}

// MaxPaddedSize must match the largest bucket above.
const MaxPaddedSize = 131072

var (
	ErrMessageTooLargeToPad = errors.New("protocol: message exceeds the largest padding bucket")
	ErrInvalidPadding       = errors.New("protocol: malformed padded frame")
)

// Pad prefixes data with its real length (4 bytes, big-endian) and pads
// the total up to the next bucket size with random bytes (not zeros, so a
// compressing intermediary can't distinguish padding from content by
// compressibility — cheap insurance even though TLS/Tor circuits aren't
// expected to compress this traffic).
func Pad(data []byte) ([]byte, error) {
	total := len(data) + 4
	bucket := -1
	for _, b := range paddingBuckets {
		if total <= b {
			bucket = b
			break
		}
	}
	if bucket == -1 {
		return nil, ErrMessageTooLargeToPad
	}
	out := make([]byte, bucket)
	out[0] = byte(len(data) >> 24)
	out[1] = byte(len(data) >> 16)
	out[2] = byte(len(data) >> 8)
	out[3] = byte(len(data))
	copy(out[4:], data)
	if _, err := rand.Read(out[4+len(data):]); err != nil {
		return nil, err
	}
	return out, nil
}

// Unpad reverses Pad.
func Unpad(padded []byte) ([]byte, error) {
	if len(padded) < 4 {
		return nil, ErrInvalidPadding
	}
	n := int(padded[0])<<24 | int(padded[1])<<16 | int(padded[2])<<8 | int(padded[3])
	if n < 0 || 4+n > len(padded) {
		return nil, ErrInvalidPadding
	}
	validBucket := false
	for _, b := range paddingBuckets {
		if len(padded) == b {
			validBucket = true
			break
		}
	}
	if !validBucket {
		return nil, ErrInvalidPadding
	}
	return padded[4 : 4+n], nil
}

// EncodePadded marshals an Envelope to JSON and pads it in one step.
func EncodePadded(env Envelope) ([]byte, error) {
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	return Pad(raw)
}

// DecodePadded reverses EncodePadded.
func DecodePadded(padded []byte) (*Envelope, error) {
	raw, err := Unpad(padded)
	if err != nil {
		return nil, err
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	return &env, nil
}
