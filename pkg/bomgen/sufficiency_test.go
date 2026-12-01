// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSufficientRule(t *testing.T) {
	cases := []struct {
		components, lock int
		want             bool
	}{
		{0, 0, false},  // nothing scanned
		{0, 10, false}, // nothing scanned with a lock file
		{1, 0, true},   // complete small project, no lock file to compare
		{3, 0, true},   // small complete project is not penalised
		{5, 10, true},  // exactly 50%
		{4, 10, false}, // below 50%
		{69, 69, true}, // full coverage
	}
	for _, c := range cases {
		if got := Sufficient(c.components, c.lock); got != c.want {
			t.Errorf("Sufficient(%d, %d) = %v, want %v", c.components, c.lock, got, c.want)
		}
	}
}

func TestLockEntriesCounts(t *testing.T) {
	root := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package-lock.json", `{"packages":{"":{},"node_modules/a":{},"node_modules/b":{}}}`)
	if n := LockEntries(root, stackOf(t, "npm")); n != 2 {
		t.Errorf("npm lock entries = %d, want 2", n)
	}

	rootRust := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootRust, "Cargo.lock"), []byte("version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1\"\nsource = \"registry+x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := LockEntries(rootRust, stackOf(t, "rust")); n != 1 {
		t.Errorf("rust lock entries = %d, want 1 (workspace package excluded)", n)
	}

	goRoot := t.TempDir()
	goSum := "a.io/x v1.0.0 h1:AAA=\na.io/x v1.0.0/go.mod h1:BBB=\nb.io/y v2.0.0 h1:CCC=\n"
	if err := os.WriteFile(filepath.Join(goRoot, "go.sum"), []byte(goSum), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := LockEntries(goRoot, stackOf(t, "go")); n != 2 {
		t.Errorf("go.sum entries = %d, want 2 (go.mod-only lines excluded)", n)
	}
}
