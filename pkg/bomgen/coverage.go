// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

// Group values for CertInItem.Group.
const (
	// GroupDerived marks elements the generated file fills by itself.
	GroupDerived = "derived"
	// GroupProvided marks elements that come from the platform or from user input.
	GroupProvided = "provided"
)

// CertInItem is one CERT-In element and whether the generated SBOM fills it.
type CertInItem struct {
	Element string `json:"element"` // human name, for example "Timestamp"
	Path    string `json:"path"`    // where it lives in the SBOM
	Present bool   `json:"present"`
	Value   string `json:"value"` // the value written to the SBOM, empty when absent
	Group   string `json:"group"` // GroupDerived or GroupProvided
}

// FieldCount is a named field and how many components have it.
type FieldCount struct {
	Field  string `json:"field"`
	Filled int    `json:"filled"`
	Total  int    `json:"total"`
}

// ComponentCoverage is the filled-field status of one component, with the
// values the detail view shows.
type ComponentCoverage struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Purl        string   `json:"purl"`
	Source      string   `json:"source"` // provenance label, for example "primary"
	Licenses    []string `json:"licenses"`
	SourceFile  string   `json:"sourceFile"` // manifest the component came from; "" when not recorded
	Ecosystem   string   `json:"ecosystem"`  // purl type, for example npm or golang
	Hashes      []string `json:"hashes"`     // "ALG value", one per hash
	Description string   `json:"description"`
	Supplier    string   `json:"supplier"`
	Author      string   `json:"author"`
	Filled      int      `json:"filled"`
	Total       int      `json:"total"`
	Missing     []string `json:"missing"`
}

// DependencyRow is one entry of the dependency graph.
type DependencyRow struct {
	Ref       string `json:"ref"`
	DependsOn int    `json:"dependsOn"`
}

// Coverage summarises how much of the SBOM is filled in. It is computed from the
// final document, so it reflects what a reader of the file will see.
type Coverage struct {
	Components   int                 `json:"components"`
	CertIn       []CertInItem        `json:"certIn"`
	CertInFilled int                 `json:"certInFilled"`
	CertInTotal  int                 `json:"certInTotal"`
	Fields       []FieldCount        `json:"fields"`
	PerComponent []ComponentCoverage `json:"perComponent"`
	Dependencies []DependencyRow     `json:"dependencies"`
}

// componentFields are the per-component fields counted in the summary.
var componentFields = []string{"name", "version", "description", "licenses", "hashes", "purl", "supplier", "author"}

// ComputeCoverage reads a CycloneDX JSON document and returns its coverage
// summary. It returns nil for documents that are not CycloneDX JSON.
func ComputeCoverage(doc []byte) *Coverage {
	var root map[string]interface{}
	if json.Unmarshal(doc, &root) != nil {
		return nil
	}
	if bf, _ := root["bomFormat"].(string); bf != "CycloneDX" {
		return nil
	}
	meta, _ := root["metadata"].(map[string]interface{})
	primary, _ := meta["component"].(map[string]interface{})

	cov := &Coverage{}
	cov.CertIn = certInStatus(root, meta, primary)
	for _, it := range cov.CertIn {
		cov.CertInTotal++
		if it.Present {
			cov.CertInFilled++
		}
	}

	comps := asSlice(root["components"])
	cov.Components = len(comps)
	filledPer := map[string]int{}
	for _, f := range componentFields {
		filledPer[f] = 0
	}
	for _, raw := range comps {
		c, _ := raw.(map[string]interface{})
		if c == nil {
			continue
		}
		cc := ComponentCoverage{
			Purl:        strField(c, "purl"),
			Source:      cdxProperty(c, "knoxctl:source"),
			Licenses:    licenseNames(c["licenses"]),
			SourceFile:  sourceFileOf(c),
			Ecosystem:   ecosystemOf(strField(c, "purl")),
			Hashes:      hashValues(c["hashes"]),
			Description: strField(c, "description"),
			Author:      strField(c, "author"),
		}
		cc.Name = strField(c, "name")
		cc.Version = strField(c, "version")
		if s, _ := c["supplier"].(map[string]interface{}); s != nil {
			cc.Supplier = strField(s, "name")
		}
		for _, f := range componentFields {
			cc.Total++
			// A hash counts only when a lock file confirms it.
			if componentHas(c, f) && !(f == "hashes" && cdxProperty(c, HashVerifiedProperty) == "false") {
				cc.Filled++
				filledPer[f]++
			} else {
				cc.Missing = append(cc.Missing, f)
			}
		}
		cov.PerComponent = append(cov.PerComponent, cc)
	}
	for _, f := range componentFields {
		cov.Fields = append(cov.Fields, FieldCount{Field: f, Filled: filledPer[f], Total: len(comps)})
	}

	for _, raw := range asSlice(root["dependencies"]) {
		d, _ := raw.(map[string]interface{})
		if d == nil {
			continue
		}
		ref, _ := d["ref"].(string)
		cov.Dependencies = append(cov.Dependencies, DependencyRow{Ref: ref, DependsOn: len(asSlice(d["dependsOn"]))})
	}
	return cov
}

// certInStatus reports the CERT-In elements that the SBOM can carry, in the
// order of the CERT-In guideline, with the value written for each one. The
// paths match the fields written by the enrichment step.
func certInStatus(root, meta, primary map[string]interface{}) []CertInItem {
	item := func(element, path, group, value string) CertInItem {
		return CertInItem{Element: element, Path: path, Present: strings.TrimSpace(value) != "", Value: value, Group: group}
	}
	authors := []string{}
	for _, a := range asSlice(meta["authors"]) {
		am, _ := a.(map[string]interface{})
		if n := strField(am, "name"); n != "" {
			authors = append(authors, n)
		}
	}
	supplier := ""
	if s, _ := meta["supplier"].(map[string]interface{}); s != nil {
		supplier = strField(s, "name")
	}
	hashes := hashValues(primary["hashes"])
	hashValue := ""
	if len(hashes) > 0 {
		hashValue = hashes[0]
		if len(hashes) > 1 {
			hashValue = fmt.Sprintf("%s (+%d more)", hashes[0], len(hashes)-1)
		}
	}
	deps := len(asSlice(root["dependencies"]))
	vulns := len(asSlice(root["vulnerabilities"]))
	depsValue, vulnsValue := "", ""
	if deps > 0 {
		depsValue = fmt.Sprintf("%d entries", deps)
	}
	if vulns > 0 {
		vulnsValue = fmt.Sprintf("%d entries", vulns)
	}

	return []CertInItem{
		item("Timestamp", "metadata.timestamp", GroupDerived, strField(meta, "timestamp")),
		item("Author", "metadata.authors", GroupDerived, strings.Join(authors, ", ")),
		item("Component name", "metadata.component.name", GroupDerived, strField(primary, "name")),
		item("Component version", "metadata.component.version", GroupDerived, strField(primary, "version")),
		item("Unique identifier", "metadata.component.purl", GroupDerived, strField(primary, "purl")),
		item("License", "metadata.component.licenses", GroupDerived, strings.Join(licenseNames(primary["licenses"]), ", ")),
		item("Hash", "metadata.component.hashes", GroupDerived, hashValue),
		item("Component dependencies", "dependencies[]", GroupDerived, depsValue),
		item("Supplier", "metadata.supplier", GroupProvided, supplier),
		item("Description", "metadata.component.description", GroupProvided, strField(primary, "description")),
		item("Origin", "metadata.component.author", GroupProvided, strField(primary, "author")),
		item("Release date", "metadata.component.properties[certin:release_date]", GroupProvided, cdxProperty(primary, "certin:release_date")),
		item("EOL date", "metadata.component.properties[certin:eol_date]", GroupProvided, cdxProperty(primary, "certin:eol_date")),
		item("Criticality", "metadata.component.properties[certin:criticality]", GroupProvided, cdxProperty(primary, "certin:criticality")),
		item("Executable", "metadata.component.properties[certin:executable]", GroupProvided, cdxProperty(primary, "certin:executable")),
		item("Archive", "metadata.component.properties[certin:archive]", GroupProvided, cdxProperty(primary, "certin:archive")),
		item("Structured", "metadata.component.properties[certin:structured]", GroupProvided, cdxProperty(primary, "certin:structured")),
		item("Patch status", "metadata.component.properties[certin:patch_status]", GroupProvided, cdxProperty(primary, "certin:patch_status")),
		item("Usage restrictions", "metadata.component.properties[certin:usage_restrictions]", GroupProvided, cdxProperty(primary, "certin:usage_restrictions")),
		item("Notes", "metadata.component.properties[certin:notes]", GroupProvided, cdxProperty(primary, "certin:notes")),
		item("Vulnerabilities", "vulnerabilities[]", GroupProvided, vulnsValue),
	}
}

// strField returns a string field, trimmed, or "" when absent.
func strField(m map[string]interface{}, key string) string {
	s, _ := m[key].(string)
	return strings.TrimSpace(s)
}

// cdxProperty returns the value of a named CycloneDX property, or "".
func cdxProperty(c map[string]interface{}, name string) string {
	for _, p := range asSlice(c["properties"]) {
		pm, _ := p.(map[string]interface{})
		if n, _ := pm["name"].(string); n == name {
			v, _ := pm["value"].(string)
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// licenseNames returns the licence ids, names or expressions of a licences array.
func licenseNames(v interface{}) []string {
	out := []string{}
	for _, raw := range asSlice(v) {
		e, _ := raw.(map[string]interface{})
		if e == nil {
			continue
		}
		if expr := strField(e, "expression"); expr != "" {
			out = append(out, expr)
			continue
		}
		lic, _ := e["license"].(map[string]interface{})
		if id := strField(lic, "id"); id != "" {
			out = append(out, id)
		} else if name := strField(lic, "name"); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// hashValues returns "ALG value" for each hash of a component.
func hashValues(v interface{}) []string {
	out := []string{}
	for _, raw := range asSlice(v) {
		h, _ := raw.(map[string]interface{})
		if h == nil {
			continue
		}
		alg, content := strField(h, "alg"), strField(h, "content")
		if content != "" {
			out = append(out, strings.TrimSpace(alg+" "+content))
		}
	}
	return out
}

// componentHas reports whether a component carries the named field.
func componentHas(c map[string]interface{}, field string) bool {
	switch field {
	case "supplier":
		s, _ := c["supplier"].(map[string]interface{})
		return len(s) > 0
	case "author":
		a, _ := c["author"].(string)
		return strings.TrimSpace(a) != ""
	}
	switch v := c[field].(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case []interface{}:
		return len(v) > 0
	}
	return false
}

// sourceFileOf returns the manifest or lock file a component was read from, as
// the engine recorded it. It checks the generator's SrcFile property, then the
// package scanner's location property, then the first evidence location. An
// empty result means the engine did not record a file.
func sourceFileOf(c map[string]interface{}) string {
	for _, name := range []string{"SrcFile", "syft:location:0:path"} {
		if v := cdxProperty(c, name); v != "" {
			return v
		}
	}
	ev, _ := c["evidence"].(map[string]interface{})
	for _, o := range asSlice(ev["occurrences"]) {
		om, _ := o.(map[string]interface{})
		if loc := strField(om, "location"); loc != "" {
			return loc
		}
	}
	return ""
}

// ecosystemOf returns the purl type ("npm", "golang", "pypi" ...), or "".
func ecosystemOf(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	if i := strings.Index(rest, "/"); i > 0 {
		return rest[:i]
	}
	return ""
}

// RelativeSourceFiles rewrites each component's source file relative to the
// scanned root, with forward slashes, so the report can match it to the files
// detection listed. Paths outside the root are kept as they are.
func RelativeSourceFiles(cov *Coverage, root string) {
	if cov == nil {
		return
	}
	// Engines do not always write the same leading part of the root (one drops
	// the leading "/tmp/"), so try each trailing part of the root, longest first.
	var segs []string
	for _, seg := range strings.Split(filepath.ToSlash(filepath.Clean(root)), "/") {
		if seg != "" {
			segs = append(segs, seg)
		}
	}
	for i := range cov.PerComponent {
		sf := strings.TrimPrefix(filepath.ToSlash(cov.PerComponent[i].SourceFile), "/")
		if sf == "" {
			continue
		}
		for k := 0; k < len(segs); k++ {
			prefix := strings.Join(segs[k:], "/") + "/"
			if len(sf) >= len(prefix) && strings.EqualFold(sf[:len(prefix)], prefix) {
				sf = sf[len(prefix):]
				break
			}
		}
		cov.PerComponent[i].SourceFile = sf
	}
}
