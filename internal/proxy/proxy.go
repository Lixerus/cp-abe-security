// Package proxy implements the core reverse proxy that intercepts S3
// requests to MinIO, enforces CP-ABE access control, and transparently
// encrypts/decrypts object contents. Every PUT encrypts the body with
// a random DEK (AES-256-GCM), then wraps the DEK with the ABE policy.
// Every GET fetches the encrypted object, unwraps the DEK via ABE, and
// decrypts the body. Auth is managed via Bearer session tokens that map
// to ABE UserKeys stored in an in-memory session manager.
package proxy

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	minio "github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	gofeabe "github.com/fentec-project/gofe/abe"

	myabe "github.com/yourname/zero-trust-minio/internal/abe"
	"github.com/yourname/zero-trust-minio/internal/audit"
	"github.com/yourname/zero-trust-minio/internal/tee"
)

// ---------------------------------------------------------------------------
// Configuration types — each maps to a section of config.yaml
// ---------------------------------------------------------------------------

// MinIOConfig holds connection parameters for the upstream MinIO server.
type MinIOConfig struct {
	Endpoint  string `mapstructure:"endpoint"`
	AccessKey string `mapstructure:"access_key"`
	SecretKey string `mapstructure:"secret_key"`
	UseSSL    bool   `mapstructure:"use_ssl"`
}

// ProxyConfig holds the proxy's own runtime parameters.
type ProxyConfig struct {
	ListenAddr      string `mapstructure:"listen_addr"`
	MaxObjectSizeMB int64  `mapstructure:"max_object_size_mb"`
	DefaultPolicy   string `mapstructure:"default_policy"`
}

// AAConfig specifies where AA (Attribute Authority) data is stored on disk.
type AAConfig struct {
	StoragePath string `mapstructure:"storage_path"`
}

// AuditConfig specifies the audit log path and the HMAC signing key file.
type AuditConfig struct {
	LogPath        string `mapstructure:"log_path"`
	SigningKeyPath string `mapstructure:"signing_key_path"`
}

// TEEConfig controls whether the TEE simulation is enabled (stub).
type TEEConfig struct {
	Enabled bool `mapstructure:"enabled"`
}

// Config aggregates all configuration sub-sections. Used with viper to
// unmarshal config.yaml into a typed struct.
type Config struct {
	MinIO MinIOConfig   `mapstructure:"minio"`
	Proxy ProxyConfig   `mapstructure:"proxy"`
	AA    AAConfig      `mapstructure:"aa"`
	Audit AuditConfig   `mapstructure:"audit"`
	TEE   TEEConfig     `mapstructure:"tee"`
}

// ---------------------------------------------------------------------------
// Session manager interface and in-memory implementation
// ---------------------------------------------------------------------------

// SessionManager defines the contract for managing authenticated sessions.
// Implementations may use in-memory maps (for MVP), Redis (for production),
// or other backends.
type SessionManager interface {
	CreateSession(userKey *myabe.UserKey) (sessionID string, err error)
	GetUserKey(sessionID string) (*myabe.UserKey, error)
	DeleteSession(sessionID string)
}

// sessionEntry stores a UserKey with an expiration time so sessions
// automatically expire after the TTL.
type sessionEntry struct {
	userKey   *myabe.UserKey
	expiresAt time.Time
}

// memorySessionManager implements SessionManager with an in-memory map
// protected by a sync.RWMutex. Sessions expire after a configurable TTL.
type memorySessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*sessionEntry
	ttl      time.Duration
}

// NewMemorySessionManager creates an in-memory session manager with the
// given TTL. Sessions are identified by UUIDv4 and expire after TTL.
func NewMemorySessionManager(ttl time.Duration) SessionManager {
	return &memorySessionManager{
		sessions: make(map[string]*sessionEntry),
		ttl:      ttl,
	}
}

// CreateSession generates a new UUID session ID, stores the UserKey
// with an expiration time, and returns the session ID to the caller.
func (sm *memorySessionManager) CreateSession(userKey *myabe.UserKey) (string, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sessionID := uuid.New().String()
	sm.sessions[sessionID] = &sessionEntry{
		userKey:   userKey,
		expiresAt: time.Now().Add(sm.ttl),
	}
	return sessionID, nil
}

// GetUserKey retrieves the UserKey for a session ID. Returns an error
// if the session does not exist or has expired. Expired sessions are
// automatically cleaned up on access.
func (sm *memorySessionManager) GetUserKey(sessionID string) (*myabe.UserKey, error) {
	sm.mu.RLock()
	entry, ok := sm.sessions[sessionID]
	sm.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("session not found")
	}
	if time.Now().After(entry.expiresAt) {
		sm.DeleteSession(sessionID)
		return nil, fmt.Errorf("session expired")
	}
	return entry.userKey, nil
}

// DeleteSession removes a session from the map, effectively logging
// the user out and invalidating their bearer token.
func (sm *memorySessionManager) DeleteSession(sessionID string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	delete(sm.sessions, sessionID)
}

// ---------------------------------------------------------------------------
// Proxy — the main request-handling engine
// ---------------------------------------------------------------------------

// Proxy is the central struct that holds all dependencies for handling
// S3-like requests with ABE encryption and decryption.
type Proxy struct {
	minioClient    *minio.Client
	sessionManager SessionManager
	abeParams      *myabe.GlobalParams
	pubKeys        []*gofeabe.MAABEPubKey
	auditLogger    *audit.Logger
	maxObjectSize  int64
	defaultPolicy  string
}

// loadSigningKey reads an HMAC signing key from a file, trimming
// whitespace. The key is used by the audit logger for HMAC computation.
func loadSigningKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimSpace(string(data))), nil
}

// NewProxy creates a Proxy from configuration. Steps:
//  1. Create a MinIO client using the provided endpoint and credentials.
//  2. Initialize the session manager with 1-hour TTL.
//  3. Create fresh ABE global params (overwritten later by SetABEParams).
//  4. Set the default policy (fallback if no X-Abe-Policy header).
//  5. Optionally initialize the audit logger if a log path is configured.
func NewProxy(cfg *Config) (*Proxy, error) {
	cl, err := minio.New(cfg.MinIO.Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.MinIO.AccessKey, cfg.MinIO.SecretKey, ""),
		Secure: cfg.MinIO.UseSSL,
	})
	if err != nil {
		return nil, fmt.Errorf("proxy: failed to create minio client: %w", err)
	}

	maxSize := cfg.Proxy.MaxObjectSizeMB
	if maxSize <= 0 {
		maxSize = 50
	}

	p := &Proxy{
		minioClient:    cl,
		sessionManager: NewMemorySessionManager(1 * time.Hour),
		abeParams:      myabe.NewGlobalParams(),
		pubKeys:        make([]*gofeabe.MAABEPubKey, 0),
		maxObjectSize:  maxSize * 1024 * 1024,
		defaultPolicy:  cfg.Proxy.DefaultPolicy,
	}

	if p.defaultPolicy == "" {
		p.defaultPolicy = "(dept:finance AND clearance:secret)"
	}

	if cfg.Audit.LogPath != "" {
		var key []byte
		if cfg.Audit.SigningKeyPath != "" {
			key, err = loadSigningKey(cfg.Audit.SigningKeyPath)
			if err != nil {
				return nil, fmt.Errorf("proxy: failed to load audit signing key: %w", err)
			}
		}
		l, err := audit.NewLogger(cfg.Audit.LogPath, key)
		if err != nil {
			return nil, fmt.Errorf("proxy: failed to create audit logger: %w", err)
		}
		p.auditLogger = l
	}

	return p, nil
}

// SetAuditLogger allows replacing the audit logger after construction
// (e.g., in tests where the config file path is not available).
func (p *Proxy) SetAuditLogger(l *audit.Logger) {
	p.auditLogger = l
}

// SetABEParams replaces the ABE global parameters. Called during startup
// after loading AA data from disk.
func (p *Proxy) SetABEParams(gp *myabe.GlobalParams) {
	p.abeParams = gp
}

// SetPubKeys sets the list of authority public keys used for encryption.
// Must be called before handling PUT requests.
func (p *Proxy) SetPubKeys(pks []*gofeabe.MAABEPubKey) {
	p.pubKeys = pks
}

// Router creates and returns a gorilla/mux router with all HTTP handlers
// registered: POST /auth, PUT /{bucket}/{object}, GET /{bucket}/{object},
// DELETE /{bucket}/{object}. The router is used by the HTTP server.
func (p *Proxy) Router() *mux.Router {
	r := mux.NewRouter()
	r.HandleFunc("/auth", p.handleAuth).Methods("POST")
	r.HandleFunc("/{bucket}/{object:.*}", p.handlePut).Methods("PUT")
	r.HandleFunc("/{bucket}/{object:.*}", p.handleGet).Methods("GET")
	r.HandleFunc("/{bucket}/{object:.*}", p.handleDelete).Methods("DELETE")
	return r
}

// ---------------------------------------------------------------------------
// HTTP response helpers
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// getSession extracts the Bearer token from the Authorization header
// and looks up the corresponding UserKey in the session manager.
func (p *Proxy) getSession(r *http.Request) (*myabe.UserKey, error) {
	h := r.Header.Get("Authorization")
	if h == "" || !strings.HasPrefix(h, "Bearer ") {
		return nil, fmt.Errorf("missing or invalid authorization header")
	}
	sid := strings.TrimPrefix(h, "Bearer ")
	if sid == "" {
		return nil, fmt.Errorf("empty session id")
	}
	return p.sessionManager.GetUserKey(sid)
}

// ---------------------------------------------------------------------------
// POST /auth — create a session from a UserKey
// ---------------------------------------------------------------------------

// handleAuth accepts a base64-encoded UserKey in JSON body, deserializes
// it, creates a session, and returns a session ID. Steps:
//  1. Decode the JSON request to get the base64 user_key string.
//  2. Base64-decode and binary-unmarshal into a UserKey struct.
//  3. Create a session via the session manager.
//  4. Return the session ID and expiration time.
func (p *Proxy) handleAuth(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserKey string `json:"user_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.UserKey == "" {
		writeError(w, http.StatusBadRequest, "missing user_key")
		return
	}
	b, err := base64.StdEncoding.DecodeString(req.UserKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid base64 user_key")
		return
	}
	uk := &myabe.UserKey{}
	if err := uk.UnmarshalBinary(b); err != nil {
		writeError(w, http.StatusBadRequest, "invalid user key format")
		return
	}
	sid, err := p.sessionManager.CreateSession(uk)
	if err != nil {
		log.Printf("proxy: create session: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"session_id": sid,
		"expires_at": time.Now().Add(1 * time.Hour).Format(time.RFC3339),
	})
}

// ---------------------------------------------------------------------------
// PUT /{bucket}/{object} — encrypt and upload
// ---------------------------------------------------------------------------

// handlePut intercepts uploads, encrypts the body with ABE, and stores
// the encrypted data in MinIO. Steps:
//  1. Validate session and extract UserKey.
//  2. Auto-create the bucket if it does not exist.
//  3. Determine policy: X-Abe-Policy header > config default.
//  4. Check object size against maxObjectSize (reject >50MB for MVP).
//  5. Generate random 32-byte DEK.
//  6. Encrypt body with AES-256-GCM using the DEK.
//  7. Encrypt (wrap) the DEK with ABE under the chosen policy.
//  8. Serialize ABE ciphertext and prepend it to the encrypted body
//     (with a 4-byte length prefix) — MinIO metadata has a 2KB limit,
//     so we store the ABE ciphertext inline with the object data.
//  9. Upload the combined blob to MinIO.
// 10. Audit-log the PUT operation.
func (p *Proxy) handlePut(w http.ResponseWriter, r *http.Request) {
	uk, err := p.getSession(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid or expired session")
		return
	}
	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object := vars["object"]

	if err := p.minioClient.MakeBucket(r.Context(), bucket, minio.MakeBucketOptions{}); err != nil {
		exists, err2 := p.minioClient.BucketExists(r.Context(), bucket)
		if err2 != nil || !exists {
			log.Printf("proxy: bucket: %v", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
			return
		}
	}

	policy := r.Header.Get("X-Abe-Policy")
	if policy == "" {
		policy = p.defaultPolicy
	}

	if r.ContentLength > p.maxObjectSize {
		writeError(w, http.StatusRequestEntityTooLarge, "object exceeds size limit")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		log.Printf("proxy: read body: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if int64(len(body)) > p.maxObjectSize {
		writeError(w, http.StatusRequestEntityTooLarge, "object exceeds size limit")
		return
	}

	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		log.Printf("proxy: generate dek: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	defer tee.SecureWipe(dek)

	tAESStart := time.Now()
	encBody, err := aesGcmEncrypt(dek, body)
	tAES := time.Since(tAESStart).Microseconds()
	if err != nil {
		log.Printf("proxy: encrypt body: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	tABEStart := time.Now()
	abeCt, err := myabe.EncryptDEK(p.abeParams, policy, p.pubKeys, dek)
	tABE := time.Since(tABEStart).Microseconds()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid policy syntax")
		return
	}

	abeRaw, err := abeCt.MarshalBinary()
	if err != nil {
		log.Printf("proxy: marshal abe: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	// Format: [4-byte ABE length][ABE ciphertext][AES-GCM ciphertext]
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, uint32(len(abeRaw)))
	stored := make([]byte, 0, 4+len(abeRaw)+len(encBody))
	stored = append(stored, header...)
	stored = append(stored, abeRaw...)
	stored = append(stored, encBody...)

	log.Printf("bench: PUT policy=%q body_bytes=%d abe_ct_bytes=%d aes_enc_us=%d abe_enc_us=%d",
		policy, len(body), len(abeRaw), tAES, tABE)

	_, err = p.minioClient.PutObject(r.Context(), bucket, object,
		bytes.NewReader(stored), int64(len(stored)),
		minio.PutObjectOptions{})
	if err != nil {
		log.Printf("proxy: minio put: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if p.auditLogger != nil {
		p.auditLogger.Append(&audit.Entry{
			UserGID: uk.GID, Object: bucket + "/" + object, Action: "PUT", Policy: policy,
		})
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ---------------------------------------------------------------------------
// GET /{bucket}/{object} — fetch, decrypt, and stream
// ---------------------------------------------------------------------------

// handleGet intercepts downloads, fetches the encrypted object from
// MinIO, decrypts it, and streams the plaintext. Steps:
//  1. Validate session and extract UserKey.
//  2. Fetch the object from MinIO.
//  3. Read the 4-byte header to find the ABE ciphertext length.
//  4. Unmarshal the ABE ciphertext and decrypt the DEK via ABE.
//  5. Use the recovered DEK to AES-GCM-decrypt the body.
//  6. Stream plaintext to client with Content-Type application/octet-stream.
//  7. Audit-log the GET operation.
func (p *Proxy) handleGet(w http.ResponseWriter, r *http.Request) {
	uk, err := p.getSession(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid or expired session")
		return
	}
	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object := vars["object"]

	obj, err := p.minioClient.GetObject(r.Context(), bucket, object, minio.GetObjectOptions{})
	if err != nil {
		log.Printf("proxy: get: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	defer obj.Close()

	rawBody, err := io.ReadAll(obj)
	if err != nil {
		log.Printf("proxy: read: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if len(rawBody) < 4 {
		writeError(w, http.StatusBadRequest, "object not encrypted with ABE")
		return
	}
	abeLen := binary.BigEndian.Uint32(rawBody[:4])
	if len(rawBody) < int(4+abeLen) {
		writeError(w, http.StatusBadRequest, "object not encrypted with ABE")
		return
	}
	abeRaw := rawBody[4 : 4+abeLen]
	encBody := rawBody[4+abeLen:]
	abeCt := &myabe.Ciphertext{}
	if err := abeCt.UnmarshalBinary(abeRaw); err != nil {
		log.Printf("proxy: unmarshal: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	tABEStart := time.Now()
	dek, err := myabe.DecryptDEK(p.abeParams, abeCt, uk)
	tABE := time.Since(tABEStart).Microseconds()
	if err != nil {
		writeError(w, http.StatusForbidden, "access denied: attributes do not satisfy policy")
		return
	}
	defer tee.SecureWipe(dek)

	tAESStart := time.Now()
	plaintext, err := aesGcmDecrypt(dek, encBody)
	tAES := time.Since(tAESStart).Microseconds()
	if err != nil {
		log.Printf("proxy: decrypt: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if p.auditLogger != nil {
		p.auditLogger.Append(&audit.Entry{
			UserGID: uk.GID, Object: bucket + "/" + object, Action: "GET", Policy: abeCt.Policy,
		})
	}

	log.Printf("bench: GET object=%s/%s body_bytes=%d abe_ct_bytes=%d abe_dec_us=%d aes_dec_us=%d",
		bucket, object, len(plaintext), len(abeRaw), tABE, tAES)

	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	w.Write(plaintext)
}

// ---------------------------------------------------------------------------
// DELETE /{bucket}/{object} — passthrough with audit
// ---------------------------------------------------------------------------

// handleDelete forwards the DELETE request to MinIO without any
// cryptographic operations, then audit-logs the deletion.
func (p *Proxy) handleDelete(w http.ResponseWriter, r *http.Request) {
	uk, err := p.getSession(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid or expired session")
		return
	}
	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object := vars["object"]

	err = p.minioClient.RemoveObject(r.Context(), bucket, object, minio.RemoveObjectOptions{})
	if err != nil {
		log.Printf("proxy: delete: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if p.auditLogger != nil {
		p.auditLogger.Append(&audit.Entry{
			UserGID: uk.GID, Object: bucket + "/" + object, Action: "DELETE",
		})
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ---------------------------------------------------------------------------
// AES-256-GCM encryption helpers
// ---------------------------------------------------------------------------

// aesGcmEncrypt encrypts plaintext with AES-256-GCM using the given key.
// Output format: [12-byte nonce][ciphertext + 16-byte GCM tag].
// The nonce is randomly generated each time for semantic security.
func aesGcmEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	out := make([]byte, len(nonce)+len(ct))
	copy(out, nonce)
	copy(out[len(nonce):], ct)
	return out, nil
}

// aesGcmDecrypt decrypts data produced by aesGcmEncrypt. It extracts
// the nonce from the first 12 bytes, then authenticates and decrypts
// the remainder. Returns an error if authentication fails (tampered data).
func aesGcmDecrypt(key, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(data) < ns {
		return nil, fmt.Errorf("ciphertext too short")
	}
	return gcm.Open(nil, data[:ns], data[ns:], nil)
}
