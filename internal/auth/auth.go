// Package auth provides ephemeral key derivation and authenticated encryption
// for wrapping/unwrapping ABE user keys during session management.
// It uses HMAC-SHA256 for key derivation and ChaCha20-Poly1305 for
// authenticated encryption, ensuring both confidentiality and integrity
// of user key material while in transit or at rest in the session store.
package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/yourname/zero-trust-minio/internal/abe"
)

// EphemeralShare holds the encrypted user key and its nonce.
// The ciphertext is produced by ChaCha20-Poly1305, which provides
// authenticated encryption (confidentiality + integrity).
type EphemeralShare struct {
	Ciphertext []byte
	Nonce      []byte
}

// DeriveEphemeralKey derives a 256-bit ephemeral key from a user secret
// and nonce using HMAC-SHA256. The HMAC construction ensures that the
// derived key is pseudorandom and cannot be predicted without the secret.
// The nonce ensures freshness—the same secret with different nonces
// produces different keys.
func DeriveEphemeralKey(userSecret, nonce []byte) []byte {
	h := hmac.New(sha256.New, userSecret)
	h.Write(nonce)
	return h.Sum(nil)
}

// WrapUserKey encrypts a serialized ABE UserKey using ChaCha20-Poly1305
// with the ephemeral key. Steps:
//  1. Marshal the UserKey to binary format.
//  2. Create a ChaCha20-Poly1305 AEAD cipher with the ephemeral key.
//  3. Generate a random nonce and seal (encrypt + authenticate) the data.
// Returns the EphemeralShare containing ciphertext and nonce.
func WrapUserKey(userKey *abe.UserKey, ephemeralKey []byte) (*EphemeralShare, error) {
	plaintext, err := userKey.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("auth: failed to marshal user key: %w", err)
	}

	aead, err := chacha20poly1305.New(ephemeralKey)
	if err != nil {
		return nil, fmt.Errorf("auth: failed to create ChaCha20-Poly1305: %w", err)
	}

	nonce := make([]byte, chacha20poly1305.NonceSize)
	ciphertext := aead.Seal(nil, nonce, plaintext, nil)

	return &EphemeralShare{
		Ciphertext: ciphertext,
		Nonce:      nonce,
	}, nil
}

// UnwrapUserKey decrypts an EphemeralShare and deserializes the UserKey.
// Steps:
//  1. Create a ChaCha20-Poly1305 AEAD cipher with the same ephemeral key.
//  2. Use the nonce from the share to Open (decrypt + verify) the ciphertext.
//  3. Unmarshal the recovered binary data back into a UserKey struct.
// Returns an error if authentication fails (wrong key or tampered data).
func UnwrapUserKey(share *EphemeralShare, ephemeralKey []byte) (*abe.UserKey, error) {
	aead, err := chacha20poly1305.New(ephemeralKey)
	if err != nil {
		return nil, fmt.Errorf("auth: failed to create ChaCha20-Poly1305: %w", err)
	}

	plaintext, err := aead.Open(nil, share.Nonce, share.Ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("auth: failed to decrypt user key: %w", err)
	}

	uk := &abe.UserKey{}
	if err := uk.UnmarshalBinary(plaintext); err != nil {
		return nil, fmt.Errorf("auth: failed to unmarshal user key: %w", err)
	}

	return uk, nil
}
