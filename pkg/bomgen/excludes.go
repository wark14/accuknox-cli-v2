// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

// defaultExcludeDirs are folders that hold copied libraries or test output, not
// the project's own dependencies. Scanning them adds packages that belong to
// other code (for example bower_components inside a test results folder).
// node_modules is not here: with no lock file, the generator reads the declared
// dependencies from it, so excluding it drops them.
var defaultExcludeDirs = []string{
	"_results",
	"test-results",
	"TestResults",
	"bower_components",
	"wwwroot/lib",
}

// DefaultExcludes returns the glob patterns skipped on every scan: each folder
// name at any depth, both as a directory and as its contents.
func DefaultExcludes() []string {
	var out []string
	for _, d := range defaultExcludeDirs {
		out = append(out, "**/"+d, "**/"+d+"/**")
	}
	return out
}

// WithDefaultExcludes returns the default patterns followed by the user's, with
// duplicates removed and empty entries dropped.
func WithDefaultExcludes(user []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range append(DefaultExcludes(), user...) {
		if e == "" || seen[e] {
			continue
		}
		seen[e] = true
		out = append(out, e)
	}
	return out
}
