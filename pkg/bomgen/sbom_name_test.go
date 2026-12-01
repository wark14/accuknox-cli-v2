// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"strings"
	"testing"
)

func TestRepoNameFromURL(t *testing.T) {
	cases := map[string]string{
		"https://github.com/acme/widgets.git": "widgets",
		"https://github.com/acme/widgets":     "widgets",
		"https://github.com/acme/widgets/":    "widgets",
		"git@github.com:acme/widgets.git":     "widgets",
		"https://gitlab.example.com/g/sub/r":  "r",
		"":                                    "",
	}
	for in, want := range cases {
		if got := RepoNameFromURL(in); got != want {
			t.Errorf("RepoNameFromURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSBOMArgsUsesSourceNameForGitClone(t *testing.T) {
	// After a git clone the source is a temp folder named "repo"; the SBOM must
	// record the repository name instead.
	a := SBOMArgs(SBOMParams{Source: "/tmp/knoxctl-sbom-1/repo", SourceName: "widgets", Format: "cyclonedx-json"}, "/out.json")
	if !strings.Contains(strings.Join(a, " "), "--source-name widgets") {
		t.Errorf("source-name not overridden: %v", a)
	}
	b := SBOMArgs(SBOMParams{Source: "/proj/app", Format: "cyclonedx-json"}, "/out.json")
	if !strings.Contains(strings.Join(b, " "), "--source-name app") {
		t.Errorf("default source-name changed: %v", b)
	}
}
