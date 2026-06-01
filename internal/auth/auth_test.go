package auth

import (
	"bytes"
	"testing"

	myabe "github.com/yourname/zero-trust-minio/internal/abe"
)

// TestDeriveEphemeralKey verifies that DeriveEphemeralKey is deterministic
// (same secret + nonce → same key) and produces a 32-byte output, and
// that different nonces yield different keys.
func TestDeriveEphemeralKey(t *testing.T) {
	secret := []byte("user-secret")
	nonce := []byte("test-nonce-12345")
	key1 := DeriveEphemeralKey(secret, nonce)
	key2 := DeriveEphemeralKey(secret, nonce)
	if !bytes.Equal(key1, key2) {
		t.Fatal("keys should be deterministic")
	}
	if len(key1) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(key1))
	}

	key3 := DeriveEphemeralKey(secret, []byte("different-nonce"))
	if bytes.Equal(key1, key3) {
		t.Fatal("different nonce should produce different key")
	}
}

// TestWrapUnwrapUserKey verifies a full wrap/unwrap round-trip using
// a real ABE UserKey and ChaCha20-Poly1305 encryption.
func TestWrapUnwrapUserKey(t *testing.T) {
	gp := myabe.NewGlobalParams()
	auth, err := myabe.NewAuthority(gp, "auth1", []string{"attr1"})
	if err != nil {
		t.Fatal(err)
	}

	uk, err := myabe.IssueUserKey(gp, []*myabe.Authority{auth}, "user1", []string{"attr1"})
	if err != nil {
		t.Fatal(err)
	}

	secret := []byte("user-secret-for-testing")
	nonce := []byte("wrap-nonce-12345678")
	ephKey := DeriveEphemeralKey(secret, nonce)

	share, err := WrapUserKey(uk, ephKey)
	if err != nil {
		t.Fatalf("WrapUserKey failed: %v", err)
	}

	if len(share.Ciphertext) == 0 {
		t.Fatal("ciphertext should not be empty")
	}

	uk2, err := UnwrapUserKey(share, ephKey)
	if err != nil {
		t.Fatalf("UnwrapUserKey failed: %v", err)
	}

	if uk2.GID != "user1" {
		t.Fatalf("GID mismatch: %s", uk2.GID)
	}
	if len(uk2.Keys) != 1 {
		t.Fatalf("key count mismatch: %d", len(uk2.Keys))
	}
}

// TestUnwrapWithWrongKey verifies that decryption with a different key
// fails (authentication error from ChaCha20-Poly1305).
func TestUnwrapWithWrongKey(t *testing.T) {
	gp := myabe.NewGlobalParams()
	auth, _ := myabe.NewAuthority(gp, "auth1", []string{"attr1"})
	uk, _ := myabe.IssueUserKey(gp, []*myabe.Authority{auth}, "user1", []string{"attr1"})

	secret := []byte("correct-secret")
	nonce := []byte("test-nonce-value-12")
	ephKey := DeriveEphemeralKey(secret, nonce)

	share, _ := WrapUserKey(uk, ephKey)

	wrongKey := DeriveEphemeralKey([]byte("wrong-secret"), nonce)
	_, err := UnwrapUserKey(share, wrongKey)
	if err == nil {
		t.Fatal("expected error with wrong key")
	}
}
