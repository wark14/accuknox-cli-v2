// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"regexp"
	"strings"
)

var driveLetter = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

// pathLike reports whether a name is a file-system path: relative (./ ../ .),
// absolute (/ or \) or starting with a drive letter. No package name in a
// supported ecosystem can begin that way, so such a name is never a package.
func pathLike(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if s == "." || s == ".." || driveLetter.MatchString(s) {
		return true
	}
	for _, p := range []string{"./", "../", ".\\", "..\\", "/", "\\"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// IsPathArtifact reports whether a CycloneDX component is a file-system path
// rather than a package. The generator produces these when it cannot list the
// modules of a project and reads go.mod replace targets (for example
// "../protobuf") as module names. They have no real version. The rule checks
// the name and the purl body, not the version, so it works without one.
func IsPathArtifact(c map[string]interface{}) bool {
	if name, _ := c["name"].(string); pathLike(name) {
		return true
	}
	purl, _ := c["purl"].(string)
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return false
	}
	i := strings.Index(rest, "/")
	if i < 0 {
		return false
	}
	body := rest[i+1:]
	if j := strings.IndexAny(body, "@?#"); j >= 0 {
		body = body[:j]
	}
	return pathLike(body)
}

// DropPathArtifacts removes path-shaped components from a CycloneDX document
// and any dependency links that point at them. It returns the cleaned document
// and the names it removed. Other formats are returned unchanged.
func DropPathArtifacts(doc []byte) ([]byte, []string, error) {
	var root map[string]interface{}
	if err := json.Unmarshal(doc, &root); err != nil {
		return doc, nil, err
	}
	if bf, _ := root["bomFormat"].(string); bf != "CycloneDX" {
		return doc, nil, nil
	}
	comps, _ := root["components"].([]interface{})
	dropped := map[string]bool{}
	var names []string
	kept := make([]interface{}, 0, len(comps))
	for _, raw := range comps {
		c, _ := raw.(map[string]interface{})
		if c != nil && IsPathArtifact(c) {
			if ref, _ := c["bom-ref"].(string); ref != "" {
				dropped[ref] = true
			}
			if purl, _ := c["purl"].(string); purl != "" {
				dropped[purl] = true
			}
			name, _ := c["name"].(string)
			names = append(names, name)
			continue
		}
		kept = append(kept, raw)
	}
	if len(names) == 0 {
		return doc, nil, nil
	}
	root["components"] = kept
	if deps, ok := root["dependencies"].([]interface{}); ok {
		outDeps := make([]interface{}, 0, len(deps))
		for _, raw := range deps {
			d, _ := raw.(map[string]interface{})
			if d == nil {
				outDeps = append(outDeps, raw)
				continue
			}
			if ref, _ := d["ref"].(string); dropped[ref] {
				continue
			}
			if on, ok := d["dependsOn"].([]interface{}); ok {
				keep := make([]interface{}, 0, len(on))
				for _, x := range on {
					if s, _ := x.(string); !dropped[s] {
						keep = append(keep, x)
					}
				}
				d["dependsOn"] = keep
			}
			outDeps = append(outDeps, d)
		}
		root["dependencies"] = outDeps
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return doc, nil, err
	}
	return out, names, nil
}
