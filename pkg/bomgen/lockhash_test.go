// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTmp(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLockHashesNpmAndCargo(t *testing.T) {
	dir := t.TempDir()
	// sha512 of the lodash tarball, as in the verified npm test.
	writeTmp(t, dir, "package-lock.json", `{"packages":{"":{},"node_modules/lodash":{"version":"4.17.21","integrity":"sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg=="},"node_modules/@s/p":{"version":"1.0.0"}}}`)
	h := LockHashes(dir, stackOf(t, "npm"))
	got, ok := h["lodash@4.17.21"]
	if !ok || got.Alg != "SHA-512" || len(got.Hex) != 128 {
		t.Fatalf("npm lock hash = %+v ok=%v", got, ok)
	}
	if _, ok := h["@s/p@1.0.0"]; ok {
		t.Error("package without integrity must not get a hash")
	}

	cdir := t.TempDir()
	sum := "ddc6f9cc94d67c0e21aaf7eda3a010fd3af78ebf6e096aa6e2e13c79749cce4f"
	writeTmp(t, cdir, "Cargo.lock", "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nchecksum = \""+sum+"\"\n")
	ch := LockHashes(cdir, stackOf(t, "rust"))
	if ch["serde@1.0.200"].Hex != sum || ch["serde@1.0.200"].Alg != "SHA-256" {
		t.Errorf("cargo lock hash = %+v", ch["serde@1.0.200"])
	}
}
