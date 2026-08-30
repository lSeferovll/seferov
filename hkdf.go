package nova

import (
	"crypto/hmac"
	"crypto/sha256"
)

// hkdfExtract implements HKDF-Extract (RFC 5869) using HMAC-SHA256.
func hkdfExtract(salt, ikm []byte) []byte {
	if salt == nil {
		salt = make([]byte, sha256.Size)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

// hkdfExpand implements HKDF-Expand (RFC 5869) using HMAC-SHA256.
func hkdfExpand(prk, info []byte, length int) []byte {
	var t []byte
	out := make([]byte, 0, length)
	counter := byte(1)
	for len(out) < length {
		mac := hmac.New(sha256.New, prk)
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{counter})
		t = mac.Sum(nil)
		out = append(out, t...)
		counter++
	}
	return out[:length]
}

// hkdf derives `length` bytes from ikm using salt and info (full RFC 5869
// HKDF: Extract then Expand). Implemented directly against the stdlib
// crypto/hmac + crypto/sha256 primitives so this package has zero
// third-party dependencies.
func hkdf(salt, ikm, info []byte, length int) []byte {
	prk := hkdfExtract(salt, ikm)
	return hkdfExpand(prk, info, length)
}
