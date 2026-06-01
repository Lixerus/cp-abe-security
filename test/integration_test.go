// Package test contains the end-to-end integration test that exercises
// the full proxy pipeline: start MinIO, create authorities, issue keys,
// upload as Alice, download as Alice (success), attempt download as Bob
// (expect 403), and verify the audit log.
package test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	gofeabe "github.com/fentec-project/gofe/abe"

	myabe "github.com/yourname/zero-trust-minio/internal/abe"
	"github.com/yourname/zero-trust-minio/internal/audit"
	"github.com/yourname/zero-trust-minio/internal/proxy"
)

const testBucket = "test-bucket"
const testObject = "test-file.txt"
const testContent = "Hello CP-ABE World!"

// setupMinio starts an embedded MinIO server for testing.
// Returns the endpoint and a cleanup function.
func setupMinio(t *testing.T) (string, func()) {
	t.Helper()
	minioPath, err := exec.LookPath("minio")
	if err != nil {
		t.Skip("minio not found")
	}
	dir := t.TempDir()
	cmd := exec.Command(minioPath, "server", dir)
	u := "minioadmin"
	p := "minioadmin"
	cmd.Env = append(os.Environ(), "MINIO_ROOT_USER="+u, "MINIO_ROOT_PASSWORD="+p)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatalf("minio start: %v", err)
	}
	time.Sleep(2 * time.Second)
	return "localhost:9000", func() { cmd.Process.Kill(); cmd.Wait() }
}

// setupAA creates two authorities (finance and eng) for testing.
func setupAA(t *testing.T, gp *myabe.GlobalParams) ([]*gofeabe.MAABEPubKey, []*myabe.Authority) {
	t.Helper()
	a1, err := myabe.NewAuthority(gp, "finance", []string{"dept:finance", "clearance:secret"})
	if err != nil {
		t.Fatal(err)
	}
	a2, err := myabe.NewAuthority(gp, "eng", []string{"dept:eng", "clearance:conf"})
	if err != nil {
		t.Fatal(err)
	}
	return []*gofeabe.MAABEPubKey{a1.Auth.Pk, a2.Auth.Pk}, []*myabe.Authority{a1, a2}
}

// TestEndToEnd runs the full integration test:
//  1. Start MinIO and create authorities
//  2. Issue keys for Alice (finance+secret) and Bob (eng only)
//  3. Start the proxy and create a session for Alice
//  4. Upload a file as Alice with restrictive policy
//  5. Download as Alice → success, content matches
//  6. Download as Bob → HTTP 403
//  7. Verify the audit log is valid
func TestEndToEnd(t *testing.T) {
	endpoint, stop := setupMinio(t)
	defer stop()

	gp := myabe.NewGlobalParams()
	pks, auths := setupAA(t, gp)

	aliceKey, err := myabe.IssueUserKey(gp, auths, "alice@x", []string{"dept:finance", "clearance:secret"})
	if err != nil {
		t.Fatalf("alice key: %v", err)
	}
	bobKey, err := myabe.IssueUserKey(gp, auths, "bob@x", []string{"dept:eng"})
	if err != nil {
		t.Fatalf("bob key: %v", err)
	}

	adir := t.TempDir()
	alog, err := audit.NewLogger(filepath.Join(adir, "log"), []byte("test-audit-key-00000000000"))
	if err != nil {
		t.Fatalf("audit: %v", err)
	}

	cfg := &proxy.Config{}
	cfg.MinIO.Endpoint = endpoint
	cfg.MinIO.AccessKey = "minioadmin"
	cfg.MinIO.SecretKey = "minioadmin"
	cfg.Proxy.MaxObjectSizeMB = 50
	cfg.Proxy.DefaultPolicy = "(dept:finance AND clearance:secret)"

	p2, err := proxy.NewProxy(cfg)
	if err != nil {
		t.Fatalf("proxy: %v", err)
	}
	p2.SetABEParams(gp)
	p2.SetPubKeys(pks)
	p2.SetAuditLogger(alog)

	srv := &http.Server{Addr: ":9091", Handler: p2.Router()}
	go srv.ListenAndServe()
	defer srv.Close()
	time.Sleep(300 * time.Millisecond)
	addr := "http://localhost:9091"

	t.Run("AliceUploadDownload", func(t *testing.T) {
		b, _ := aliceKey.MarshalBinary()
		sid := auth(t, addr, base64.StdEncoding.EncodeToString(b))
		put(t, addr, sid, testBucket, testObject, []byte(testContent), "(dept:finance AND clearance:secret)")
		got := get(t, addr, sid, testBucket, testObject)
		if string(got) != testContent {
			t.Fatalf("want %q got %q", testContent, string(got))
		}
	})

	t.Run("BobDenied", func(t *testing.T) {
		b, _ := bobKey.MarshalBinary()
		sid := auth(t, addr, base64.StdEncoding.EncodeToString(b))
		u := fmt.Sprintf("%s/%s/%s", addr, testBucket, testObject)
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("Authorization", "Bearer "+sid)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Fatalf("want 403 got %d", resp.StatusCode)
		}
		var m map[string]string
		json.NewDecoder(resp.Body).Decode(&m)
		if m["error"] != "access denied: attributes do not satisfy policy" {
			t.Fatalf("unexpected error: %v", m)
		}
	})

	t.Run("AuditVerify", func(t *testing.T) {
		ok, err := alog.Verify()
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if !ok {
			t.Fatal("HMAC chain broken")
		}
	})
}

// auth is a test helper that authenticates with the proxy and returns a session ID.
func auth(t *testing.T, proxyAddr, ukB64 string) string {
	t.Helper()
	b := fmt.Sprintf(`{"user_key":"%s"}`, ukB64)
	r, err := http.Post(proxyAddr+"/auth", "application/json", bytes.NewReader([]byte(b)))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var m map[string]string
	json.NewDecoder(r.Body).Decode(&m)
	if m["error"] != "" {
		t.Fatalf("auth error: %s", m["error"])
	}
	return m["session_id"]
}

// put is a test helper that uploads a file through the proxy.
func put(t *testing.T, addr, sid, bucket, object string, data []byte, policy string) {
	t.Helper()
	u := fmt.Sprintf("%s/%s/%s", addr, bucket, object)
	req, _ := http.NewRequest("PUT", u, bytes.NewReader(data))
	req.Header.Set("Authorization", "Bearer "+sid)
	if policy != "" {
		req.Header.Set("X-Abe-Policy", policy)
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		b, _ := io.ReadAll(r.Body)
		t.Fatalf("PUT %d: %s", r.StatusCode, string(b))
	}
}

// get is a test helper that downloads a file through the proxy and returns its content.
func get(t *testing.T, addr, sid, bucket, object string) []byte {
	t.Helper()
	u := fmt.Sprintf("%s/%s/%s", addr, bucket, object)
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("Authorization", "Bearer "+sid)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		b, _ := io.ReadAll(r.Body)
		t.Fatalf("GET %d: %s", r.StatusCode, string(b))
	}
	d, _ := io.ReadAll(r.Body)
	return d
}
