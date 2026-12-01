// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// LockHash is a digest that a lock file records for one package version.
type LockHash struct {
	Alg string // SHA-256, SHA-512, ...
	Hex string // lower-case hex digest
}

// LockHashes returns the verifiable hashes recorded in the stack's lock files,
// keyed by "name@version". Only formats that store a real artifact digest are
// read; anything else is left out, so no hash is invented.
func LockHashes(root string, s Stack) map[string]LockHash {
	out := map[string]LockHash{}
	for _, lf := range s.Lockfiles {
		data, err := os.ReadFile(filepath.Join(root, lf)) // #nosec G304 — under scanned root
		if err != nil {
			continue
		}
		switch lf {
		case "package-lock.json":
			var doc struct {
				Packages map[string]struct {
					Version   string `json:"version"`
					Integrity string `json:"integrity"`
				} `json:"packages"`
			}
			if json.Unmarshal(data, &doc) == nil {
				for k, p := range doc.Packages {
					name := npmNameFromKey(k)
					if name == "" || p.Version == "" {
						continue
					}
					if h, ok := sriToHex(p.Integrity); ok {
						out[name+"@"+p.Version] = h
					}
				}
			}
		case "packages.lock.json":
			var doc struct {
				Dependencies map[string]map[string]struct {
					Resolved    string `json:"resolved"`
					ContentHash string `json:"contentHash"`
				} `json:"dependencies"`
			}
			if json.Unmarshal(data, &doc) == nil {
				for _, tfm := range doc.Dependencies {
					for name, d := range tfm {
						if d.Resolved == "" || d.ContentHash == "" {
							continue
						}
						if raw, err := base64.StdEncoding.DecodeString(d.ContentHash); err == nil {
							out[name+"@"+d.Resolved] = LockHash{Alg: "SHA-512", Hex: hex.EncodeToString(raw)}
						}
					}
				}
			}
		case "Cargo.lock":
			for _, block := range splitBlocks(string(data), "[[package]]") {
				name := tomlValue(block, "name")
				version := tomlValue(block, "version")
				sum := tomlValue(block, "checksum")
				if name != "" && version != "" && isHex(sum) && len(sum) == 64 {
					out[name+"@"+version] = LockHash{Alg: "SHA-256", Hex: strings.ToLower(sum)}
				}
			}
		case "uv.lock", "poetry.lock":
			for _, block := range splitBlocks(string(data), "[[package]]") {
				name := tomlValue(block, "name")
				version := tomlValue(block, "version")
				if name == "" || version == "" {
					continue
				}
				if m := sha256Re.FindStringSubmatch(block); m != nil {
					out[name+"@"+version] = LockHash{Alg: "SHA-256", Hex: m[1]}
				}
			}
		}
	}
	return out
}

var sha256Re = regexp.MustCompile(`sha256[:=]\s*"?([0-9a-fA-F]{64})`)

// npmNameFromKey turns a package-lock key such as "node_modules/@s/pkg" into
// "@s/pkg". The root entry (empty key) yields "".
func npmNameFromKey(k string) string {
	i := strings.LastIndex(k, "node_modules/")
	if i < 0 {
		return ""
	}
	return k[i+len("node_modules/"):]
}

// sriToHex decodes a Subresource Integrity value ("sha512-<base64>").
func sriToHex(s string) (LockHash, bool) {
	alg, b64, ok := strings.Cut(s, "-")
	if !ok {
		return LockHash{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return LockHash{}, false
	}
	names := map[string]string{"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
	a, known := names[strings.ToLower(alg)]
	if !known {
		return LockHash{}, false
	}
	return LockHash{Alg: a, Hex: hex.EncodeToString(raw)}, true
}

func splitBlocks(s, marker string) []string {
	parts := strings.Split(s, marker)
	if len(parts) < 2 {
		return nil
	}
	return parts[1:]
}

var tomlLine = regexp.MustCompile(`(?m)^(\w+)\s*=\s*"([^"]*)"`)

func tomlValue(block, key string) string {
	for _, m := range tomlLine.FindAllStringSubmatch(block, -1) {
		if m[1] == key {
			return m[2]
		}
	}
	return ""
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
