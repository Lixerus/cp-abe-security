// Command client is a demo CLI that exercises the CP-ABE proxy.
// It loads a user key (produced by `aa keygen`), authenticates with
// the proxy, and performs upload or download operations.
//
// Usage:
//
//	client --key <user_key.json> --op upload|download --bucket <b> --object <o> \
//	       [--file <path>] [--policy "attr1 AND attr2"]
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

func main() {
	var (
		proxyAddr   string
		userKeyFile string
		op          string
		bucket      string
		object      string
		file        string
		policy      string
	)

	fs := flag.NewFlagSet("client", flag.ExitOnError)
	fs.StringVar(&proxyAddr, "proxy", "http://localhost:8080", "proxy address")
	fs.StringVar(&userKeyFile, "key", "", "user key JSON file")
	fs.StringVar(&op, "op", "", "operation: upload or download")
	fs.StringVar(&bucket, "bucket", "", "bucket name")
	fs.StringVar(&object, "object", "", "object name")
	fs.StringVar(&file, "file", "", "file path (upload) or output path (download)")
	fs.StringVar(&policy, "policy", "", "ABE policy for upload (X-Abe-Policy header)")
	fs.Parse(os.Args[1:])

	if userKeyFile == "" || op == "" || bucket == "" || object == "" {
		fmt.Fprintf(os.Stderr, "Usage: client --key <file> --op upload|download --bucket <b> --object <o> [--file <f>] [--policy <p>]\n")
		os.Exit(1)
	}

	ukData, err := os.ReadFile(userKeyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to read key file: %v\n", err)
		os.Exit(1)
	}
	var ukOut struct {
		UserKey string `json:"user_key"`
	}
	if err := json.Unmarshal(ukData, &ukOut); err != nil {
		fmt.Fprintf(os.Stderr, "invalid key file: %v\n", err)
		os.Exit(1)
	}

	authResult, err := auth(proxyAddr, ukOut.UserKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "auth failed: %v\n", err)
		os.Exit(1)
	}
	sessionID := authResult["session_id"]
	fmt.Printf("session: %s\n", sessionID)

	switch op {
	case "upload":
		data, err := os.ReadFile(file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to read file: %v\n", err)
			os.Exit(1)
		}
		if err := upload(proxyAddr, sessionID, bucket, object, data, policy); err != nil {
			fmt.Fprintf(os.Stderr, "upload failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("upload ok")
	case "download":
		data, err := download(proxyAddr, sessionID, bucket, object)
		if err != nil {
			fmt.Fprintf(os.Stderr, "download failed: %v\n", err)
			os.Exit(1)
		}
		if file != "" {
			os.WriteFile(file, data, 0644)
		} else {
			os.Stdout.Write(data)
		}
		fmt.Println("download ok")
	default:
		fmt.Fprintf(os.Stderr, "unknown op: %s\n", op)
		os.Exit(1)
	}
}

// auth sends the base64-encoded UserKey to the proxy's /auth endpoint
// and returns the session ID. The proxy creates a session and returns
// a bearer token that must be included in subsequent requests.
func auth(proxyAddr, userKeyB64 string) (map[string]string, error) {
	body := fmt.Sprintf(`{"user_key":"%s"}`, userKeyB64)
	resp, err := http.Post(proxyAddr+"/auth", "application/json", strings.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("http: %w", err)
	}
	defer resp.Body.Close()

	var result struct {
		SessionID string `json:"session_id"`
		ExpiresAt string `json:"expires_at"`
		Error     string `json:"error"`
	}
	json.NewDecoder(resp.Body).Decode(&result)
	if result.Error != "" {
		return nil, fmt.Errorf(result.Error)
	}
	return map[string]string{"session_id": result.SessionID}, nil
}

// upload sends a PUT request to the proxy with the object data and
// optional X-Abe-Policy header. The proxy encrypts the data with
// AES-256-GCM and wraps the DEK with the ABE policy.
func upload(proxyAddr, sessionID, bucket, object string, data []byte, policy string) error {
	url := fmt.Sprintf("%s/%s/%s", proxyAddr, bucket, object)
	req, err := http.NewRequest("PUT", url, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+sessionID)
	if policy != "" {
		req.Header.Set("X-Abe-Policy", policy)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

// download sends a GET request to the proxy. The proxy fetches the
// encrypted object from MinIO, decrypts it (ABE + AES-GCM), and
// returns the plaintext bytes.
func download(proxyAddr, sessionID, bucket, object string) ([]byte, error) {
	url := fmt.Sprintf("%s/%s/%s", proxyAddr, bucket, object)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+sessionID)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	return io.ReadAll(resp.Body)
}
