// Command aa (Attribute Authority CLI) manages MA-ABE authorities and
// issues user keys. It provides three subcommands:
//
//	setup         — Initialises authorities from a JSON definition file
//	keygen        — Issues a UserKey for a given GID and attribute set
//	export-pubkeys — Exports the public keys for use by the proxy
//
// Usage:
//
//	aa setup --config config.yaml --attrs authorities.json
//	aa keygen --user <gid> --attrs "attr1,attr2"
//	aa export-pubkeys --out pubkeys.json
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	gofeabe "github.com/fentec-project/gofe/abe"

	myabe "github.com/yourname/zero-trust-minio/internal/abe"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: aa <command> [args]\nCommands: setup, keygen, export-pubkeys\n")
		os.Exit(1)
	}

	cmd := os.Args[1]
	switch cmd {
	case "setup":
		setupCmd()
	case "keygen":
		keygenCmd()
	case "export-pubkeys":
		exportPubKeysCmd()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		os.Exit(1)
	}
}

// setupCmd initialises the AA storage directory with:
//   - aa-data/global.json: base64-encoded global parameters
//   - aa-data/authority_<id>.json: per-authority secret key material
//     (Alpha and Y big.Int values serialised as strings)
//   - aa-data/pubkeys.json: all authority public keys as a JSON array
//
// The authorities JSON file must have the format:
//
//	[{"id": "finance", "attrs": ["dept:finance", "clearance:secret"]}, ...]
func setupCmd() {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	configPath := fs.String("config", "config.yaml", "config file path")
	attrsPath := fs.String("attrs", "authorities.json", "authorities JSON path")
	fs.Parse(os.Args[2:])

	_ = configPath

	data, err := os.ReadFile(*attrsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to read attrs file: %v\n", err)
		os.Exit(1)
	}

	var authorities []struct {
		ID    string   `json:"id"`
		Attrs []string `json:"attrs"`
	}
	if err := json.Unmarshal(data, &authorities); err != nil {
		fmt.Fprintf(os.Stderr, "invalid authorities JSON: %v\n", err)
		os.Exit(1)
	}

	storagePath := "aa-data"
	if err := os.MkdirAll(storagePath, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "failed to create storage: %v\n", err)
		os.Exit(1)
	}

	gp := myabe.NewGlobalParams()
	gpRaw, _ := gp.MarshalBinary()
	if err := os.WriteFile(filepath.Join(storagePath, "global.json"), []byte(base64.StdEncoding.EncodeToString(gpRaw)), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "failed to write global params: %v\n", err)
		os.Exit(1)
	}

	pubKeys := make([]*gofeabe.MAABEPubKey, 0)

	for _, a := range authorities {
		auth, err := myabe.NewAuthority(gp, a.ID, a.Attrs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to create authority %s: %v\n", a.ID, err)
			os.Exit(1)
		}

		// Serialise the authority's secret key material (big.Int values)
		// so that keygen can reconstruct the authority offline.
		authData := struct {
			ID    string            `json:"id"`
			Attrs []string          `json:"attrs"`
			Alpha map[string]string `json:"alpha"`
			Y     map[string]string `json:"y"`
		}{
			ID:    a.ID,
			Attrs: a.Attrs,
			Alpha: make(map[string]string),
			Y:     make(map[string]string),
		}
		for _, at := range a.Attrs {
			authData.Alpha[at] = auth.Auth.Sk.Alpha[at].String()
			authData.Y[at] = auth.Auth.Sk.Y[at].String()
		}

		authFile := filepath.Join(storagePath, fmt.Sprintf("authority_%s.json", a.ID))
		authJSON, _ := json.MarshalIndent(authData, "", "  ")
		if err := os.WriteFile(authFile, authJSON, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "failed to write authority %s: %v\n", a.ID, err)
			os.Exit(1)
		}

		pubKeys = append(pubKeys, auth.Auth.Pk)
	}

	pubKeysData := struct {
		Keys []*gofeabe.MAABEPubKey `json:"public_keys"`
	}{Keys: pubKeys}
	pubJSON, _ := json.MarshalIndent(pubKeysData, "", "  ")
	if err := os.WriteFile(filepath.Join(storagePath, "pubkeys.json"), pubJSON, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "failed to write pubkeys: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("setup complete: aa-data/ created")
}

// keygenCmd loads the global params and authority secret keys from
// aa-data/, reconstructs the authorities, and issues a UserKey for
// the given user GID and comma-separated attribute list.
// Outputs JSON with "user_gid" and "user_key" (base64-encoded binary).
func keygenCmd() {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	userGID := fs.String("user", "", "user global ID")
	attrsStr := fs.String("attrs", "", "comma-separated attribute list")
	fs.Parse(os.Args[2:])

	if *userGID == "" || *attrsStr == "" {
		fmt.Fprintf(os.Stderr, "Usage: aa keygen --user <gid> --attrs \"attr1,attr2\"\n")
		os.Exit(1)
	}
	userAttribs := strings.Split(*attrsStr, ",")

	storagePath := "aa-data"

	gpData, err := os.ReadFile(filepath.Join(storagePath, "global.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "run 'aa setup' first: %v\n", err)
		os.Exit(1)
	}
	gpRaw, _ := base64.StdEncoding.DecodeString(string(gpData))
	gp := myabe.NewGlobalParams()
	gp.UnmarshalBinary(gpRaw)

	pubData, err := os.ReadFile(filepath.Join(storagePath, "pubkeys.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "run 'aa setup' first: %v\n", err)
		os.Exit(1)
	}
	var pkData struct {
		Keys []*gofeabe.MAABEPubKey `json:"public_keys"`
	}
	json.Unmarshal(pubData, &pkData)

	authFiles, _ := filepath.Glob(filepath.Join(storagePath, "authority_*.json"))
	if len(authFiles) == 0 {
		fmt.Fprintf(os.Stderr, "no authorities found, run 'aa setup' first\n")
		os.Exit(1)
	}

	var auths []*myabe.Authority
	for _, af := range authFiles {
		data, err := os.ReadFile(af)
		if err != nil {
			continue
		}
		var authData struct {
			ID    string            `json:"id"`
			Attrs []string          `json:"attrs"`
			Alpha map[string]string `json:"alpha"`
			Y     map[string]string `json:"y"`
		}
		if err := json.Unmarshal(data, &authData); err != nil {
			continue
		}

		auth, err := myabe.NewAuthority(gp, authData.ID, authData.Attrs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to recreate authority %s: %v\n", authData.ID, err)
			os.Exit(1)
		}

		// Restore the authority's secret key from the stored big.Int strings.
		for _, at := range authData.Attrs {
			if av, ok := authData.Alpha[at]; ok {
				auth.Auth.Sk.Alpha[at] = new(big.Int)
				auth.Auth.Sk.Alpha[at].SetString(av, 10)
			}
			if yv, ok := authData.Y[at]; ok {
				auth.Auth.Sk.Y[at] = new(big.Int)
				auth.Auth.Sk.Y[at].SetString(yv, 10)
			}
		}

		auths = append(auths, auth)
	}

	userKeyRaw, err := myabe.IssueUserKey(gp, auths, *userGID, userAttribs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to issue user key: %v\n", err)
		os.Exit(1)
	}

	ukBytes, err := userKeyRaw.MarshalBinary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to marshal user key: %v\n", err)
		os.Exit(1)
	}

	ukB64 := base64.StdEncoding.EncodeToString(ukBytes)
	out := map[string]string{"user_gid": *userGID, "user_key": ukB64}
	outJSON, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(outJSON))
}

// exportPubKeysCmd copies the stored public keys from aa-data/pubkeys.json
// to a specified output path (defaults to pubkeys.json). The proxy can
// load this file at startup.
func exportPubKeysCmd() {
	fs := flag.NewFlagSet("export-pubkeys", flag.ExitOnError)
	outPath := fs.String("out", "pubkeys.json", "output path")
	fs.Parse(os.Args[2:])

	storagePath := "aa-data"
	src := filepath.Join(storagePath, "pubkeys.json")
	data, err := os.ReadFile(src)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run 'aa setup' first: %v\n", err)
		os.Exit(1)
	}

	if err := os.WriteFile(*outPath, data, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "failed to write %s: %v\n", *outPath, err)
		os.Exit(1)
	}
	fmt.Printf("public keys written to %s\n", *outPath)
}
