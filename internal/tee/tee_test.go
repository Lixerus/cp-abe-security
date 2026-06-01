package tee

import (
	"errors"
	"testing"
)

// TestSecureWipe verifies that SecureWipe zeroes all bytes in a slice.
func TestSecureWipe(t *testing.T) {
	b := []byte{1, 2, 3, 4, 5}
	SecureWipe(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("byte %d not zeroed: %d", i, v)
		}
	}
}

// TestSecureWipeEmpty ensures SecureWipe handles nil and empty slices gracefully.
func TestSecureWipeEmpty(t *testing.T) {
	SecureWipe(nil)
	SecureWipe([]byte{})
}

// TestEnclaveRun verifies that Enclave.Run actually calls the provided function.
func TestEnclaveRun(t *testing.T) {
	e := &Enclave{}
	called := false
	err := e.Run(func() error {
		called = true
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("function was not called")
	}
}

// TestEnclaveRunError verifies that errors from the enclave function propagate.
func TestEnclaveRunError(t *testing.T) {
	e := &Enclave{}
	err := e.Run(func() error {
		return errors.New("test error")
	})
	if err == nil {
		t.Fatal("expected error")
	}
}
