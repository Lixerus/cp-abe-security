// Package audit provides an immutable, tamper-evident audit log.
// Every entry is chained to the previous entry via PrevHash (SHA256 of
// the previous entry's canonical data) and integrity-protected with an
// HMAC-SHA256 tag stored in the Hash field. This construction makes any
// post-hoc modification detectable by re-verifying the chain.
package audit

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Entry represents a single audit log entry. The PrevHash field links to
// the previous entry's Hash, forming a blockchain-like chain. The Hash
// field is an HMAC-SHA256 of the entry data (excluding the Hash field
// itself) using the logger's signing key.
type Entry struct {
	Timestamp string `json:"timestamp"`
	UserGID   string `json:"user_gid"`
	Object    string `json:"object"`
	Action    string `json:"action"`
	Policy    string `json:"policy,omitempty"`
	PrevHash  string `json:"prev_hash"`
	Hash      string `json:"hash"`
}

// Logger manages an append-only, HMAC-chained audit log stored as JSON
// lines. It is safe for concurrent use via a mutex. The hash chain
// provides tamper evidence: any modification, deletion, or reordering
// of entries breaks the chain.
type Logger struct {
	mu         sync.Mutex
	path       string
	signingKey []byte
	file       *os.File
	writer     *bufio.Writer
	prevHash   string
}

// NewLogger opens or creates an audit log file at the given path.
// It loads the previous entry's hash (if the file already exists) to
// continue the chain. The signing key is used for HMAC computation.
// Steps:
//  1. Open the log file in append/create mode.
//  2. Initialize a buffered writer for performance.
//  3. loadPrevHash finds the last entry's Hash to set the chain anchor.
func NewLogger(path string, signingKey []byte) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return nil, fmt.Errorf("audit: failed to open log: %w", err)
	}

	l := &Logger{
		path:       path,
		signingKey: signingKey,
		file:       f,
		writer:     bufio.NewWriter(f),
	}

	if err := l.loadPrevHash(); err != nil {
		l.Close()
		return nil, fmt.Errorf("audit: failed to load previous hash: %w", err)
	}

	return l, nil
}

// loadPrevHash reads the existing log file to find the last entry's Hash.
// This hash becomes the PrevHash for the next Append call, maintaining
// the chain across process restarts. If the file is empty, prevHash is
// set to empty string, which is valid for the first entry.
func (l *Logger) loadPrevHash() error {
	stat, err := l.file.Stat()
	if err != nil {
		return err
	}
	if stat.Size() == 0 {
		l.prevHash = ""
		return nil
	}

	f, err := os.Open(l.path)
	if err != nil {
		return err
	}
	defer f.Close()

	var lastEntry Entry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		if err := json.Unmarshal(line, &lastEntry); err != nil {
			return fmt.Errorf("audit: corrupt log entry: %w", err)
		}
	}
	l.prevHash = lastEntry.Hash
	return scanner.Err()
}

// Append writes a new audit entry. Steps:
//  1. Set Timestamp to current UTC time in RFC3339 format.
//  2. Set PrevHash to the previous entry's hash (chain linkage).
//  3. Marshal all fields except Hash to compute the HMAC over canonical data.
//  4. Compute HMAC-SHA256 and store it as hex-encoded Hash.
//  5. Marshal the complete entry (with Hash) and write it as a JSON line.
//  6. Flush to disk immediately for durability.
//  7. Update prevHash for the next entry.
func (l *Logger) Append(entry *Entry) error {
	entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	entry.PrevHash = l.prevHash

	dataNoHash, err := json.Marshal(struct {
		Timestamp string `json:"timestamp"`
		UserGID   string `json:"user_gid"`
		Object    string `json:"object"`
		Action    string `json:"action"`
		Policy    string `json:"policy,omitempty"`
		PrevHash  string `json:"prev_hash"`
	}{
		Timestamp: entry.Timestamp,
		UserGID:   entry.UserGID,
		Object:    entry.Object,
		Action:    entry.Action,
		Policy:    entry.Policy,
		PrevHash:  entry.PrevHash,
	})
	if err != nil {
		return fmt.Errorf("audit: failed to marshal entry: %w", err)
	}

	hash := computeHMAC(dataNoHash, l.signingKey)
	entry.Hash = hex.EncodeToString(hash)

	finalData, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("audit: failed to marshal final entry: %w", err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if _, err := l.writer.Write(finalData); err != nil {
		return fmt.Errorf("audit: failed to write entry: %w", err)
	}
	if _, err := l.writer.Write([]byte("\n")); err != nil {
		return fmt.Errorf("audit: failed to write newline: %w", err)
	}
	if err := l.writer.Flush(); err != nil {
		return fmt.Errorf("audit: failed to flush: %w", err)
	}

	l.prevHash = entry.Hash
	return nil
}

// Verify reads the entire log file and validates:
//  1. Hash chain integrity: each entry's PrevHash must match the previous
//     entry's Hash. The first entry must have PrevHash == "".
//  2. HMAC integrity: each entry's Hash must match a freshly computed
//     HMAC-SHA256 of its data (excluding the Hash field).
// Returns true if all entries are valid, or an error describing the
// first violation found.
func (l *Logger) Verify() (bool, error) {
	f, err := os.Open(l.path)
	if err != nil {
		return false, fmt.Errorf("audit: failed to open log: %w", err)
	}
	defer f.Close()

	var prevHash string
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var entry Entry
		if err := json.Unmarshal(line, &entry); err != nil {
			return false, fmt.Errorf("audit: line %d: corrupt entry: %w", lineNum, err)
		}

		if entry.PrevHash != prevHash {
			return false, fmt.Errorf("audit: line %d: hash chain broken: expected prev_hash=%q got %q", lineNum, prevHash, entry.PrevHash)
		}

		dataNoHash, _ := json.Marshal(struct {
			Timestamp string `json:"timestamp"`
			UserGID   string `json:"user_gid"`
			Object    string `json:"object"`
			Action    string `json:"action"`
			Policy    string `json:"policy,omitempty"`
			PrevHash  string `json:"prev_hash"`
		}{
			Timestamp: entry.Timestamp,
			UserGID:   entry.UserGID,
			Object:    entry.Object,
			Action:    entry.Action,
			Policy:    entry.Policy,
			PrevHash:  entry.PrevHash,
		})

		expectedHash := hex.EncodeToString(computeHMAC(dataNoHash, l.signingKey))
		if entry.Hash != expectedHash {
			return false, fmt.Errorf("audit: line %d: HMAC mismatch: expected %q got %q", lineNum, expectedHash, entry.Hash)
		}

		prevHash = entry.Hash
	}

	return true, scanner.Err()
}

// computeHMAC computes HMAC-SHA256 of the input data using the signing key.
// This is a helper used by both Append (to create hashes) and Verify
// (to check them).
func computeHMAC(data, key []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// Close flushes any buffered data and closes the underlying log file.
// Must be called when the Logger is no longer needed to prevent data loss.
func (l *Logger) Close() error {
	if l.writer != nil {
		l.writer.Flush()
	}
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}
