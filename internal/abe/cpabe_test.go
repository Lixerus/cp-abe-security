package abe

import (
	"bytes"
	"testing"

	gofeabe "github.com/fentec-project/gofe/abe"
)

// TestNewGlobalParams verifies that NewGlobalParams returns a valid instance.
func TestNewGlobalParams(t *testing.T) {
	gp := NewGlobalParams()
	if gp == nil || gp.M == nil {
		t.Fatal("GlobalParams should not be nil")
	}
}

// TestNewAuthority verifies authority creation with the correct ID and attributes.
func TestNewAuthority(t *testing.T) {
	gp := NewGlobalParams()
	auth, err := NewAuthority(gp, "test-auth", []string{"attr1", "attr2"})
	if err != nil {
		t.Fatalf("NewAuthority failed: %v", err)
	}
	if auth.Auth.ID != "test-auth" {
		t.Fatalf("expected test-auth, got %s", auth.Auth.ID)
	}
	if len(auth.Auth.Pk.Attribs) != 2 {
		t.Fatalf("expected 2 attribs, got %d", len(auth.Auth.Pk.Attribs))
	}
}

// TestIssueUserKey verifies that a UserKey is correctly issued for matching attributes.
func TestIssueUserKey(t *testing.T) {
	gp := NewGlobalParams()
	auth, err := NewAuthority(gp, "auth1", []string{"attr1", "attr2"})
	if err != nil {
		t.Fatal(err)
	}

	uk, err := IssueUserKey(gp, []*Authority{auth}, "user1", []string{"attr1"})
	if err != nil {
		t.Fatalf("IssueUserKey failed: %v", err)
	}
	if uk.GID != "user1" {
		t.Fatalf("expected user1, got %s", uk.GID)
	}
	if len(uk.Keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(uk.Keys))
	}
}

// TestIssueUserKeyNoMatch verifies that key issuance fails when no authority
// governs any of the requested attributes.
func TestIssueUserKeyNoMatch(t *testing.T) {
	gp := NewGlobalParams()
	auth, err := NewAuthority(gp, "auth1", []string{"attr1"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = IssueUserKey(gp, []*Authority{auth}, "user1", []string{"nonexistent"})
	if err == nil {
		t.Fatal("expected error for no matching attributes")
	}
}

// TestUserKeyMarshalRoundTrip verifies that serialising and deserialising
// a UserKey preserves all fields.
func TestUserKeyMarshalRoundTrip(t *testing.T) {
	gp := NewGlobalParams()
	auth, err := NewAuthority(gp, "auth1", []string{"attr1", "attr2"})
	if err != nil {
		t.Fatal(err)
	}

	uk, err := IssueUserKey(gp, []*Authority{auth}, "user1", []string{"attr1", "attr2"})
	if err != nil {
		t.Fatal(err)
	}

	data, err := uk.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary failed: %v", err)
	}

	uk2 := &UserKey{}
	if err := uk2.UnmarshalBinary(data); err != nil {
		t.Fatalf("UnmarshalBinary failed: %v", err)
	}

	if uk2.GID != "user1" {
		t.Fatalf("GID mismatch: %s", uk2.GID)
	}
	if len(uk2.Keys) != 2 {
		t.Fatalf("key count mismatch: %d", len(uk2.Keys))
	}
}

// TestEncryptDecryptDEK verifies a full encrypt/decrypt round-trip:
// encrypt a DEK with a policy, then decrypt with a key that satisfies it.
func TestEncryptDecryptDEK(t *testing.T) {
	gp := NewGlobalParams()
	auth, err := NewAuthority(gp, "auth1", []string{"attr1"})
	if err != nil {
		t.Fatal(err)
	}

	pks := []*gofeabe.MAABEPubKey{auth.Auth.Pk}

	uk, err := IssueUserKey(gp, []*Authority{auth}, "user1", []string{"attr1"})
	if err != nil {
		t.Fatal(err)
	}

	dek := []byte("0123456789abcdef0123456789abcdef")
	policy := "attr1"

	ct, err := EncryptDEK(gp, policy, pks, dek)
	if err != nil {
		t.Fatalf("EncryptDEK failed: %v", err)
	}

	if ct.Policy != policy {
		t.Fatalf("policy mismatch: %s", ct.Policy)
	}

	decrypted, err := DecryptDEK(gp, ct, uk)
	if err != nil {
		t.Fatalf("DecryptDEK failed: %v", err)
	}

	if !bytes.Equal(decrypted, dek) {
		t.Fatal("decrypted DEK does not match original")
	}
}

// TestCiphertextMarshalRoundTrip verifies that Ciphertext can be serialised,
// deserialised, and still decrypt correctly.
func TestCiphertextMarshalRoundTrip(t *testing.T) {
	gp := NewGlobalParams()
	auth, err := NewAuthority(gp, "auth1", []string{"attr1"})
	if err != nil {
		t.Fatal(err)
	}

	pks := []*gofeabe.MAABEPubKey{auth.Auth.Pk}
	dek := []byte("0123456789abcdef0123456789abcdef")

	ct, err := EncryptDEK(gp, "attr1", pks, dek)
	if err != nil {
		t.Fatal(err)
	}

	data, err := ct.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary failed: %v", err)
	}

	ct2 := &Ciphertext{}
	if err := ct2.UnmarshalBinary(data); err != nil {
		t.Fatalf("UnmarshalBinary failed: %v", err)
	}

	if ct2.Policy != ct.Policy {
		t.Fatal("policy mismatch after round-trip")
	}

	uk, err := IssueUserKey(gp, []*Authority{auth}, "user1", []string{"attr1"})
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptDEK(gp, ct2, uk)
	if err != nil {
		t.Fatalf("DecryptDEK after round-trip failed: %v", err)
	}

	if !bytes.Equal(decrypted, dek) {
		t.Fatal("decrypted DEK mismatch after round-trip")
	}
}

// TestMultiAuthEncryptDecryptRoundtrip verifies encryption and decryption
// with multiple authorities, using a compound AND policy.
func TestMultiAuthEncryptDecryptRoundtrip(t *testing.T) {
	gp := NewGlobalParams()

	a1, err := NewAuthority(gp, "finance", []string{"dept:finance", "clearance:secret"})
	if err != nil {
		t.Fatal(err)
	}
	a2, err := NewAuthority(gp, "eng", []string{"dept:eng", "clearance:conf"})
	if err != nil {
		t.Fatal(err)
	}

	pks := []*gofeabe.MAABEPubKey{a1.Auth.Pk, a2.Auth.Pk}

	uk, err := IssueUserKey(gp, []*Authority{a1, a2}, "alice@x", []string{"dept:finance", "clearance:secret"})
	if err != nil {
		t.Fatal(err)
	}

	dek := []byte("0123456789abcdef0123456789abcdef")
	policy := "(dept:finance AND clearance:secret)"

	ct, err := EncryptDEK(gp, policy, pks, dek)
	if err != nil {
		t.Fatal(err)
	}

	dec, err := DecryptDEK(gp, ct, uk)
	if err != nil {
		t.Fatalf("direct decrypt failed: %v", err)
	}
	if !bytes.Equal(dec, dek) {
		t.Fatal("direct decrypt mismatch")
	}

	data, err := ct.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	ct2 := &Ciphertext{}
	if err := ct2.UnmarshalBinary(data); err != nil {
		t.Fatal(err)
	}

	dec2, err := DecryptDEK(gp, ct2, uk)
	if err != nil {
		t.Fatalf("decrypt after marshal roundtrip failed: %v", err)
	}
	if !bytes.Equal(dec2, dek) {
		t.Fatal("decrypt after roundtrip mismatch")
	}
}

// TestUserKeyJSONRoundTrip verifies JSON (base64-wrapped binary) round-trip.
func TestUserKeyJSONRoundTrip(t *testing.T) {
	gp := NewGlobalParams()
	auth, err := NewAuthority(gp, "auth1", []string{"attr1"})
	if err != nil {
		t.Fatal(err)
	}

	uk, err := IssueUserKey(gp, []*Authority{auth}, "user1", []string{"attr1"})
	if err != nil {
		t.Fatal(err)
	}

	j, err := uk.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON failed: %v", err)
	}

	uk2 := &UserKey{}
	if err := uk2.UnmarshalJSON(j); err != nil {
		t.Fatalf("UnmarshalJSON failed: %v", err)
	}

	if uk2.GID != "user1" {
		t.Fatalf("GID mismatch after JSON round-trip: %s", uk2.GID)
	}
}
