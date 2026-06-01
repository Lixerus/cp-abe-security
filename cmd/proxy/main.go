// Command proxy starts the CP-ABE reverse proxy server.
// It reads configuration from config.yaml using viper, loads
// the global parameters and public keys from aa-data/, creates
// a Proxy instance with an in-memory session manager, and starts
// the HTTP server on the configured listen address (default :8080).
//
// Usage:
//
//	proxy --config config.yaml
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/spf13/viper"
	gofeabe "github.com/fentec-project/gofe/abe"

	myabe "github.com/yourname/zero-trust-minio/internal/abe"
	"github.com/yourname/zero-trust-minio/internal/proxy"
)

func main() {
	cfgPath := "config.yaml"
	if len(os.Args) > 1 && os.Args[1] == "--config" && len(os.Args) > 2 {
		cfgPath = os.Args[2]
	}

	v := viper.New()
	v.SetConfigFile(cfgPath)
	if err := v.ReadInConfig(); err != nil {
		log.Fatalf("failed to read config: %v", err)
	}

	var cfg proxy.Config
	if err := v.Unmarshal(&cfg); err != nil {
		log.Fatalf("failed to unmarshal config: %v", err)
	}

	p, err := proxy.NewProxy(&cfg)
	if err != nil {
		log.Fatalf("failed to create proxy: %v", err)
	}

	if err := loadAA(p); err != nil {
		log.Fatalf("failed to load AA data: %v", err)
	}

	addr := cfg.Proxy.ListenAddr
	if addr == "" {
		addr = ":8080"
	}

	log.Printf("proxy starting on %s", addr)
	if err := http.ListenAndServe(addr, p.Router()); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

// loadAA reads the ABE global parameters and public keys from the
// aa-data/ directory and configures the proxy with them. Steps:
//  1. Read and base64-decode aa-data/global.json.
//  2. Unmarshal into GlobalParams and set on the proxy.
//  3. Read aa-data/pubkeys.json and parse the public key array.
//  4. Set the public keys on the proxy for encryption operations.
func loadAA(p *proxy.Proxy) error {
	storagePath := "aa-data"

	gpData, err := os.ReadFile(storagePath + "/global.json")
	if err != nil {
		return fmt.Errorf("load global params: %w", err)
	}
	gpRaw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(gpData)))
	gp := myabe.NewGlobalParams()
	if err := gp.UnmarshalBinary(gpRaw); err != nil {
		return fmt.Errorf("unmarshal global params: %w", err)
	}
	p.SetABEParams(gp)

	pubData, err := os.ReadFile(storagePath + "/pubkeys.json")
	if err != nil {
		return fmt.Errorf("load pubkeys: %w", err)
	}
	var pkData struct {
		Keys []*gofeabe.MAABEPubKey `json:"public_keys"`
	}
	if err := json.Unmarshal(pubData, &pkData); err != nil {
		return fmt.Errorf("unmarshal pubkeys: %w", err)
	}
	p.SetPubKeys(pkData.Keys)

	return nil
}
