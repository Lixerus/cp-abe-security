package proxy

import (
	"testing"
	"time"

	myabe "github.com/yourname/zero-trust-minio/internal/abe"
	"github.com/yourname/zero-trust-minio/internal/audit"
)

// TestNewProxyDefaultConfig verifies that NewProxy creates a Proxy with
// sensible defaults (50MB max size, non-empty default policy, valid params).
func TestNewProxyDefaultConfig(t *testing.T) {
	cfg := &Config{}
	cfg.MinIO.Endpoint = "localhost:9000"
	cfg.MinIO.AccessKey = "test"
	cfg.MinIO.SecretKey = "test"

	p, err := NewProxy(cfg)
	if err != nil {
		t.Fatalf("NewProxy failed: %v", err)
	}
	if p.maxObjectSize != 50*1024*1024 {
		t.Fatalf("expected 50MB max, got %d", p.maxObjectSize)
	}
	if p.defaultPolicy == "" {
		t.Fatal("default policy should not be empty")
	}
	if p.abeParams == nil || p.abeParams.M == nil {
		t.Fatal("abeParams should be initialized")
	}
}

// TestMemorySessionManager verifies session creation, retrieval, and deletion.
func TestMemorySessionManager(t *testing.T) {
	sm := NewMemorySessionManager(1 * time.Hour)

	gp := myabe.NewGlobalParams()
	auth, _ := myabe.NewAuthority(gp, "t", []string{"a1"})
	uk, _ := myabe.IssueUserKey(gp, []*myabe.Authority{auth}, "user1", []string{"a1"})

	sid, err := sm.CreateSession(uk)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if sid == "" {
		t.Fatal("empty session id")
	}

	got, err := sm.GetUserKey(sid)
	if err != nil {
		t.Fatalf("GetUserKey: %v", err)
	}
	if got.GID != "user1" {
		t.Fatalf("GID mismatch: %s", got.GID)
	}

	sm.DeleteSession(sid)

	_, err = sm.GetUserKey(sid)
	if err == nil {
		t.Fatal("expected error after deletion")
	}
}

// TestMemorySessionManagerExpired verifies that expired sessions are rejected.
// Using TTL=0 makes sessions expire immediately.
func TestMemorySessionManagerExpired(t *testing.T) {
	sm := NewMemorySessionManager(0)

	gp := myabe.NewGlobalParams()
	auth, _ := myabe.NewAuthority(gp, "t", []string{"a1"})
	uk, _ := myabe.IssueUserKey(gp, []*myabe.Authority{auth}, "user1", []string{"a1"})

	sid, _ := sm.CreateSession(uk)
	time.Sleep(1 * time.Millisecond)

	_, err := sm.GetUserKey(sid)
	if err == nil {
		t.Fatal("expected expired session error")
	}
}

// TestSetABEParams verifies that SetABEParams replaces the proxy's params.
func TestSetABEParams(t *testing.T) {
	cfg := &Config{}
	cfg.MinIO.Endpoint = "localhost:9000"
	cfg.MinIO.AccessKey = "test"
	cfg.MinIO.SecretKey = "test"

	p, _ := NewProxy(cfg)
	gp2 := myabe.NewGlobalParams()
	p.SetABEParams(gp2)
	if p.abeParams != gp2 {
		t.Fatal("abeParams not set")
	}
}

// TestSetAuditLogger verifies that SetAuditLogger attaches a logger to the proxy.
func TestSetAuditLogger(t *testing.T) {
	cfg := &Config{}
	cfg.MinIO.Endpoint = "localhost:9000"
	cfg.MinIO.AccessKey = "test"
	cfg.MinIO.SecretKey = "test"

	p, _ := NewProxy(cfg)
	l, _ := audit.NewLogger(t.TempDir()+"/audit.log", []byte("key"))
	p.SetAuditLogger(l)
	if p.auditLogger == nil {
		t.Fatal("auditLogger not set")
	}
}

// TestRouterRoutes verifies that Router() returns a non-nil mux router.
func TestRouterRoutes(t *testing.T) {
	cfg := &Config{}
	cfg.MinIO.Endpoint = "localhost:9000"
	cfg.MinIO.AccessKey = "test"
	cfg.MinIO.SecretKey = "test"

	p, _ := NewProxy(cfg)
	r := p.Router()
	if r == nil {
		t.Fatal("router should not be nil")
	}
}

// TestAesGcmRoundTrip verifies AES-256-GCM encryption and decryption.
func TestAesGcmRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	plaintext := []byte("hello world this is a test")

	encrypted, err := aesGcmEncrypt(key, plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	decrypted, err := aesGcmDecrypt(key, encrypted)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if string(decrypted) != string(plaintext) {
		t.Fatalf("mismatch: %s", string(decrypted))
	}
}

// TestAesGcmWrongKey verifies that AES-GCM decryption with the wrong key fails.
func TestAesGcmWrongKey(t *testing.T) {
	key := make([]byte, 32)
	plaintext := []byte("test data")
	encrypted, _ := aesGcmEncrypt(key, plaintext)

	wrongKey := make([]byte, 32)
	wrongKey[0] = 1
	_, err := aesGcmDecrypt(wrongKey, encrypted)
	if err == nil {
		t.Fatal("expected error with wrong key")
	}
}
