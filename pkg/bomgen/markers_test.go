// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"path/filepath"
	"sort"
	"testing"
)

func TestMarkerGlobs(t *testing.T) {
	cases := []struct {
		marker, name string
		want         bool
	}{
		{"*.csproj", "Sample.csproj", true},
		{"*.csproj", "Sample.vbproj", false},
		{"*requirements*.txt", "requirements-dev.txt", true},
		{"*requirements*.txt", "notes.txt", false},
		{"pylock.*.toml", "pylock.linux.toml", true},
		{".rockspec", "lua-5.rockspec", true},
		{"go.mod", "go.mod", true},
		{"go.mod", "go.modx", false},
		{"*Dockerfile*", "Dockerfile.dev", true},
	}
	for _, c := range cases {
		if got := markerMatches(c.marker, c.name); got != c.want {
			t.Errorf("markerMatches(%q, %q) = %v, want %v", c.marker, c.name, got, c.want)
		}
	}
}

// detectedIDs writes the named files into a temp folder and returns the stack ids detected.
func detectedIDs(t *testing.T, files ...string) []string {
	t.Helper()
	root := t.TempDir()
	for _, f := range files {
		writeFile(t, filepath.Join(root, f))
	}
	dets, err := Detect(root)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, d := range dets {
		ids = append(ids, d.Stack.ID)
	}
	sort.Strings(ids)
	return ids
}

func TestDetectFindsEveryToolManifest(t *testing.T) {
	cases := map[string][]string{
		"Sample.csproj":             {"dotnet"},
		"packages.config":           {"dotnet"},
		"Directory.Packages.props":  {"dotnet"},
		"App.sln":                   {"dotnet"},
		"requirements-dev.txt":      {"python"},
		"Pipfile.lock":              {"python"},
		"pylock.linux.toml":         {"python"},
		"go.sum":                    {"go"},
		"build.sbt.lock":            {"java"},
		"verification-metadata.xml": {"java"},
		"Gemfile.next.lock":         {"ruby"},
		"lua-5.rockspec":            {"lua"},
		"app.cabal":                 {"haskell"},
		"environment.yaml":          {"conda"},
		"Dockerfile.dev":            {"container"},
		"pubspec.yml":               {"dart"},
		"Package.resolved":          {"swift"},
		".package.resolved":         {"swift"},
		"Manifest.toml":             {"julia"},
		"project.clj":               {"clojure"},
		"mojoproject.toml":          {"mojo"},
		"conanfile.py":              {"c"},
	}
	for file, want := range cases {
		got := detectedIDs(t, file)
		if len(got) != len(want) || (len(got) == 1 && got[0] != want[0]) {
			t.Errorf("%s detected as %v, want %v", file, got, want)
		}
	}
}

func TestBuildArtifactsAreNotDetected(t *testing.T) {
	got := detectedIDs(t, "app.jar", "lib.dll", "tool.exe", "bundle.zip", "model.gguf", "pkg.rpm", "lib.so")
	if len(got) != 0 {
		t.Errorf("binary or archive files should not identify a stack, got %v", got)
	}
}

func TestEveryMarkerIsAFileGlob(t *testing.T) {
	for _, s := range Stacks() {
		for _, m := range s.Markers {
			if _, err := filepath.Match(m, "x"); err != nil {
				t.Errorf("%s: marker %q is not a valid pattern: %v", s.ID, m, err)
			}
		}
	}
}
