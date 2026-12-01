// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Upstream tool names must not reach the UI, so they must not appear in any
// user-facing requirement text.
var upstreamNames = regexp.MustCompile(`(?i)cdxgen|syft|trivy|cyclonedx-cli|blint`)

func TestEveryStackHasCompleteRequirements(t *testing.T) {
	for _, s := range Stacks() {
		if len(s.Prereqs) == 0 {
			t.Errorf("%s has no requirements", s.ID)
		}
		for _, p := range s.Prereqs {
			if p.Name == "" || p.Command == "" || p.Missing == "" || p.Check == "" {
				t.Errorf("%s: requirement %q is missing a field: %+v", s.ID, p.Name, p)
			}
			prefix := p.Check
			if i := strings.Index(p.Check, ":"); i >= 0 {
				prefix = p.Check[:i]
			}
			if prefix != "file" && prefix != "dir" && prefix != "bin" && prefix != "any" {
				t.Errorf("%s: requirement %q has an unknown check %q", s.ID, p.Name, p.Check)
			}
			for _, text := range []string{p.Name, p.Command, p.Missing} {
				if upstreamNames.MatchString(text) {
					t.Errorf("%s: requirement text names an upstream tool: %q", s.ID, text)
				}
			}
		}
		for _, text := range []string{s.HashSource.Note, s.HashSource.Check} {
			if upstreamNames.MatchString(text) {
				t.Errorf("%s: hash text names an upstream tool: %q", s.ID, text)
			}
		}
	}
}

func TestCStackDoesNotMatchEveryMakefile(t *testing.T) {
	s, ok := StackByID("c")
	if !ok {
		t.Fatal("c stack missing")
	}
	for _, m := range s.Markers {
		if m == "Makefile" {
			t.Error("Makefile must not identify a C/C++ stack")
		}
	}
}

func TestAnyCheckPassesWhenOneFileExists(t *testing.T) {
	dir := t.TempDir()
	p := Prereq{Name: "lock", Check: "any:uv.lock|poetry.lock|Pipfile.lock"}
	if CheckPrereq(p, dir).Met {
		t.Fatal("met with no lock file")
	}
	if err := os.WriteFile(filepath.Join(dir, "poetry.lock"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := CheckPrereq(p, dir); !st.Met || !strings.Contains(st.Detail, "poetry.lock") {
		t.Fatalf("status = %+v", st)
	}
}

func TestMissingTextIsCarriedToStatus(t *testing.T) {
	p := Prereq{Name: "x", Check: "file:none.lock", Missing: "hashes are lost"}
	if st := CheckPrereq(p, t.TempDir()); st.Missing != "hashes are lost" || st.Met {
		t.Fatalf("status = %+v", st)
	}
}

func TestStackIDsAreUniqueAndTypesAreDocumented(t *testing.T) {
	// Generator project types, taken from the cdxgen project-types document.
	documented := map[string]bool{
		"npm": true, "js": true, "dotnet": true, "python": true, "go": true, "java": true, "rust": true,
		"php": true, "ruby": true, "dart": true, "c": true, "swift": true, "elixir": true, "erlang": true,
		"haskell": true, "lua": true, "nix": true, "ocaml": true, "r": true, "julia": true, "clojure": true,
		"zig": true, "gleam": true, "mojo": true, "crystal": true, "nim": true, "perl": true, "elm": true,
		"spack": true,
	}
	seen := map[string]bool{}
	for _, s := range Stacks() {
		if seen[s.ID] {
			t.Errorf("duplicate stack id %s", s.ID)
		}
		seen[s.ID] = true
		if s.CDXType != "" && !documented[s.CDXType] {
			t.Errorf("%s uses project type %q, which the project-types document does not list", s.ID, s.CDXType)
		}
	}
}
