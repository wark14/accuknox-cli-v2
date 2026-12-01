// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// MinCoverage is the fraction of lock-file entries a scan must reach to be
// considered complete. It is a starting value; the bake-off decides the final
// number.
const MinCoverage = 0.5

// LockEntries counts the dependency entries recorded in a stack's lock file
// under root. It returns 0 when no lock file exists or the format is not
// counted, in which case the coverage rule is skipped.
func LockEntries(root string, s Stack) int {
	for _, lf := range s.Lockfiles {
		data, err := os.ReadFile(filepath.Join(root, lf)) // #nosec G304 — path under scanned root
		if err != nil {
			continue
		}
		if n := countLock(lf, data); n > 0 {
			return n
		}
	}
	return 0
}

func countLock(name string, data []byte) int {
	switch name {
	case "package-lock.json":
		var doc struct {
			Packages map[string]json.RawMessage `json:"packages"`
		}
		if json.Unmarshal(data, &doc) != nil {
			return 0
		}
		n := len(doc.Packages) - 1 // minus the root entry ""
		if n < 0 {
			return 0
		}
		return n
	case "packages.lock.json":
		var doc struct {
			Dependencies map[string]map[string]struct {
				Type string `json:"type"`
			} `json:"dependencies"`
		}
		if json.Unmarshal(data, &doc) != nil {
			return 0
		}
		seen := map[string]bool{}
		for _, tfm := range doc.Dependencies {
			for pkg, v := range tfm {
				if v.Type != "Project" {
					seen[pkg] = true
				}
			}
		}
		return len(seen)
	case "Cargo.lock":
		// Local (workspace) packages have no "source" line; count registry packages.
		n := 0
		for _, block := range strings.Split(string(data), "[[package]]")[1:] {
			if strings.Contains(block, "source = ") {
				n++
			}
		}
		return n
	case "uv.lock", "poetry.lock":
		n := 0
		for _, block := range strings.Split(string(data), "[[package]]")[1:] {
			if !strings.Contains(block, "editable") && !strings.Contains(block, "virtual") {
				n++
			}
		}
		return n
	case "composer.lock":
		var doc struct {
			Packages    []json.RawMessage `json:"packages"`
			PackagesDev []json.RawMessage `json:"packages-dev"`
		}
		if json.Unmarshal(data, &doc) != nil {
			return 0
		}
		return len(doc.Packages) + len(doc.PackagesDev)
	case "go.sum":
		// One h1 line per module zip; /go.mod-only lines are not counted.
		seen := map[string]bool{}
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) == 3 && !strings.HasSuffix(f[1], "/go.mod") {
				seen[f[0]+"@"+f[1]] = true
			}
		}
		return len(seen)
	case "pnpm-lock.yaml", "pubspec.lock":
		// Entries sit under a top-level "packages:" key, two spaces in.
		n, in := 0, false
		for _, line := range strings.Split(string(data), "\n") {
			if !strings.HasPrefix(line, " ") && strings.TrimSpace(line) != "" {
				in = strings.TrimSpace(line) == "packages:"
				continue
			}
			if in && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.HasSuffix(strings.TrimSpace(line), ":") {
				n++
			}
		}
		return n
	case "yarn.lock":
		// Classic format: each entry is a top-level line ending in ":".
		n := 0
		for _, line := range strings.Split(string(data), "\n") {
			if line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "#") && strings.HasSuffix(line, ":") {
				n++
			}
		}
		return n
	case "gradle.lockfile":
		n := 0
		for _, line := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(line)
			if t != "" && !strings.HasPrefix(t, "#") && t != "empty=" {
				n++
			}
		}
		return n
	case "pom.xml":
		// Maven has no lock file; count declared dependencies as the expected size.
		return strings.Count(string(data), "<dependency>")
	case "Gemfile.lock":
		re := regexp.MustCompile(`(?m)^    [^ ].* \(.+\)$`)
		return len(re.FindAll(data, -1))
	}
	return 0
}

// Sufficient applies the completeness rule to a scan:
//   - a scan with zero components is never sufficient;
//   - when the lock file has entries, the scan must reach MinCoverage of them;
//   - when no lock file exists (lockEntries == 0), any non-zero scan passes.
func Sufficient(components, lockEntries int) bool {
	if components <= 0 {
		return false
	}
	if lockEntries <= 0 {
		return true
	}
	return float64(components) >= MinCoverage*float64(lockEntries)
}
