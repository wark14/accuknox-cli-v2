// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFiles(t *testing.T, root string, files ...string) {
	t.Helper()
	for _, f := range files {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func detectionByID(dets []Detection) map[string]Detection {
	m := map[string]Detection{}
	for _, d := range dets {
		m[d.Stack.ID] = d
	}
	return m
}

func TestStackTableIntegrity(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range Stacks() {
		if s.ID == "" || s.Label == "" {
			t.Errorf("stack %+v missing ID or label", s)
		}
		if seen[s.ID] {
			t.Errorf("duplicate stack ID %q", s.ID)
		}
		seen[s.ID] = true
		switch s.Engine {
		case EngineSbomgen, EngineImgscan, EnginePkgscan:
		default:
			t.Errorf("stack %q has unknown engine %q", s.ID, s.Engine)
		}
		if len(s.Markers) == 0 {
			t.Errorf("stack %q has no markers", s.ID)
		}
		if s.HashSource.Verified && s.HashSource.File == "" {
			t.Errorf("stack %q marks hashes verified without a lock file", s.ID)
		}
	}
}

func TestDetectFindsStacksAndLockFiles(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root,
		"web/package.json", "web/package-lock.json",
		"app/App.csproj", "app/packages.lock.json",
		"svc/go.mod", "svc/go.sum",
	)

	dets, err := Detect(root)
	if err != nil {
		t.Fatal(err)
	}
	got := detectionByID(dets)

	for _, id := range []string{"npm", "dotnet", "go"} {
		if _, ok := got[id]; !ok {
			t.Errorf("stack %q not detected", id)
		}
	}
	if !got["npm"].Lockfile || !got["dotnet"].Lockfile || !got["go"].Lockfile {
		t.Errorf("lock file presence not reported: npm=%v dotnet=%v go=%v",
			got["npm"].Lockfile, got["dotnet"].Lockfile, got["go"].Lockfile)
	}
	if files := got["npm"].Files; len(files) != 2 || files[0] != "web/package-lock.json" {
		t.Errorf("npm files = %v, want sorted [web/package-lock.json web/package.json]", files)
	}
}

func TestDetectSkipsDependencyAndHiddenDirs(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root,
		"node_modules/lodash/package.json",
		"vendor/example/go.mod",
		".hidden/Cargo.toml",
	)

	dets, err := Detect(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != 0 {
		t.Errorf("expected nothing detected inside skipped dirs, got %+v", dets)
	}
}

func TestDetectLockOnlyFolderIsDetected(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, "Cargo.lock")

	dets, err := Detect(root)
	if err != nil {
		t.Fatal(err)
	}
	got := detectionByID(dets)
	rust, ok := got["rust"]
	if !ok {
		t.Fatal("lock-only folder not detected as rust")
	}
	if !rust.Lockfile {
		t.Error("lock file presence not reported for lock-only folder")
	}
}

func TestDetectMissingRootIsError(t *testing.T) {
	if _, err := Detect(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Error("expected error for missing root")
	}
}

func TestDetectFileRootIsError(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, "package.json")
	if _, err := Detect(filepath.Join(root, "package.json")); err == nil {
		t.Error("expected error when root is a file")
	}
}

func TestStackByID(t *testing.T) {
	s, ok := StackByID("rust")
	if !ok || s.Engine != EnginePkgscan {
		t.Errorf("rust lookup = %+v, %v", s, ok)
	}
	if _, ok := StackByID("nope"); ok {
		t.Error("unknown ID should not be found")
	}
}
