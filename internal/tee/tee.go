// Package tee provides a simulated Trusted Execution Environment (TEE) for
// secure memory operations. In production this would use Intel SGX via EGo
// or AMD SEV; here it simulates the interface to demonstrate intent.
package tee

import (
	"crypto/rand"
	"log"
)

// SecureWipe securely zeroes a byte slice by first overwriting with
// cryptographically random data, then setting every byte to zero.
// This prevents sensitive key material (DEKs, user keys) from persisting
// in memory after use, mitigating cold-boot and memory-scan attacks.
func SecureWipe(b []byte) {
	if len(b) == 0 {
		return
	}
	_, err := rand.Read(b)
	if err != nil {
		log.Printf("tee: rand.Read during wipe: %v", err)
	}
	for i := range b {
		b[i] = 0
	}
}

// Enclave is a simulated secure enclave that demonstrates the intent of
// running sensitive code inside a hardware-protected environment.
type Enclave struct{}

// Run executes a function inside the simulated enclave. In a real TEE
// this would involve attestation, memory encryption, and isolated execution.
// Here it simply calls the function directly, serving as a placeholder
// for production integration with SGX/SEV.
func (e *Enclave) Run(fn func() error) error {
	return fn()
}
