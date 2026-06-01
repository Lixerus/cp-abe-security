package audit

import (
	"os"
	"testing"
)

// TestLoggerAppendAndVerify verifies the full audit log lifecycle:
// append three entries (PUT, GET, GET), close, then verify the chain
// and HMACs are all valid.
func TestLoggerAppendAndVerify(t *testing.T) {
	path := t.TempDir() + "/audit.log"
	key := []byte("test-signing-key-32bytes!")

	l, err := NewLogger(path, key)
	if err != nil {
		t.Fatalf("NewLogger failed: %v", err)
	}

	entries := []*Entry{
		{UserGID: "alice", Object: "bucket/file1", Action: "PUT", Policy: "attr1"},
		{UserGID: "alice", Object: "bucket/file1", Action: "GET", Policy: "attr1"},
		{UserGID: "bob", Object: "bucket/file1", Action: "GET", Policy: "attr1"},
	}

	for _, e := range entries {
		if err := l.Append(e); err != nil {
			t.Fatalf("Append failed: %v", err)
		}
	}

	l.Close()

	ok, err := l.Verify()
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if !ok {
		t.Fatal("verification returned false")
	}
}

// TestLoggerTamperedLog verifies that appending a forged entry to the
// log file is detected by Verify.
func TestLoggerTamperedLog(t *testing.T) {
	path := t.TempDir() + "/audit.log"
	key := []byte("test-key")

	l, err := NewLogger(path, key)
	if err != nil {
		t.Fatal(err)
	}
	l.Append(&Entry{UserGID: "alice", Object: "obj", Action: "PUT"})
	l.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate tampering by appending an extra forged entry.
	corrupted := append(data, []byte(`{"corrupted":true}`+"\n")...)
	os.WriteFile(path, corrupted, 0644)

	_, err = l.Verify()
	if err == nil {
		t.Fatal("expected error for corrupted log")
	}
}
