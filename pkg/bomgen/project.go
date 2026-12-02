// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"strings"
)

// purlTypes maps a stack id to the package types (purl types) its components carry.
// A stack without an entry is scanned on its own, not split from a project run.
var purlTypes = map[string][]string{
	"npm":    {"npm"},
	"dotnet": {"nuget"},
	"python": {"pypi"},
	"go":     {"golang"},
	"java":   {"maven"},
	"rust":   {"cargo"},
	"php":    {"composer"},
	"ruby":   {"gem"},
	"dart":   {"pub"},
	"c":      {"conan"},
	"swift":  {"swift", "cocoapods"},
}

// PurlTypes returns the package types for a stack, and whether the stack can be
// split out of a project-level generator run.
func PurlTypes(stackID string) ([]string, bool) {
	t, ok := purlTypes[stackID]
	return t, ok
}

// GeneratorArgs builds one generator run over a project for several project
// types. One walk of the project covers all of them. The flags match the
// single-technology run (EngineArgsOpts), so the two produce the same components.
func GeneratorArgs(cdxTypes []string, root, outFile string, excludes []string, installDeps bool) []string {
	deps := "--no-install-deps"
	if installDeps {
		deps = "--install-deps"
	}
	args := []string{EngineSbomgen}
	for _, t := range cdxTypes {
		args = append(args, "-t", t)
	}
	args = append(args, "--spec-version", "1.6", deps, "--profile", "license-compliance")
	for _, e := range excludes {
		args = append(args, "--exclude", e)
	}
	return append(args, "-o", outFile, root)
}

// SplitCycloneDXByPurl keeps the components whose package type is one of types,
// and the dependency links between them. It returns the document and the number
// of components kept. Other formats are returned unchanged with a count of 0.
func SplitCycloneDXByPurl(doc []byte, types []string) ([]byte, int) {
	var root map[string]interface{}
	if err := json.Unmarshal(doc, &root); err != nil || root["bomFormat"] != "CycloneDX" {
		return doc, 0
	}
	want := map[string]bool{}
	for _, t := range types {
		want[t] = true
	}
	keep := map[string]bool{}
	var comps []interface{}
	comp, _ := root["components"].([]interface{})
	for _, raw := range comp {
		c, _ := raw.(map[string]interface{})
		if c == nil {
			continue
		}
		purl, _ := c["purl"].(string)
		rest, ok := strings.CutPrefix(purl, "pkg:")
		if !ok {
			continue
		}
		if i := strings.Index(rest, "/"); i > 0 && want[rest[:i]] {
			comps = append(comps, raw)
			if ref, _ := c["bom-ref"].(string); ref != "" {
				keep[ref] = true
			}
			keep[purl] = true
		}
	}
	root["components"] = comps
	if deps, ok := root["dependencies"].([]interface{}); ok {
		var out []interface{}
		for _, raw := range deps {
			d, _ := raw.(map[string]interface{})
			if d == nil {
				continue
			}
			if ref, _ := d["ref"].(string); !keep[ref] {
				continue
			}
			if on, ok := d["dependsOn"].([]interface{}); ok {
				var kept []interface{}
				for _, x := range on {
					if s, _ := x.(string); keep[s] {
						kept = append(kept, x)
					}
				}
				d["dependsOn"] = kept
			}
			out = append(out, d)
		}
		root["dependencies"] = out
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return doc, 0
	}
	return out, len(comps)
}
