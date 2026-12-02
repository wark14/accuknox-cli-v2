// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

// LabeledDoc is one engine output to merge, tagged with its provenance label.
type LabeledDoc struct {
	Label string
	Data  []byte
}

// MergeStats summarises what the merge did, for the UI and the validation log.
type MergeStats struct {
	Components     int `json:"components"`
	Added          int `json:"added"`
	FilledLicenses int `json:"filledLicenses"`
	FilledHashes   int `json:"filledHashes"`
	AltValues      int `json:"altValues"`
	HashRelabelled int `json:"hashRelabelled"`
	Dependencies   int `json:"dependencies"`
}

// Hash algorithms keyed by hex digest length.
var hexLen = map[int]string{
	40:  "SHA-1",
	64:  "SHA-256",
	96:  "SHA-384",
	128: "SHA-512",
}

var hexOnly = regexp.MustCompile(`^[0-9a-fA-F]+$`)

// licenseIDPattern accepts identifiers that look like SPDX IDs. The full SPDX
// list is not bundled, so this is a shape check only (see open items).
var licenseIDPattern = regexp.MustCompile(`^[A-Za-z0-9.+-]+$`)

// componentKey identifies a component across engines: purl first, then
// name, version and type.
func componentKey(c map[string]interface{}) string {
	if p, _ := c["purl"].(string); p != "" {
		return "purl:" + p
	}
	name, _ := c["name"].(string)
	version, _ := c["version"].(string)
	typ, _ := c["type"].(string)
	return "nv:" + typ + "|" + name + "|" + version
}

// normaliseHashes keeps only hex digests and sets the algorithm from the digest
// length, so a mislabelled value (for example SHA-256 digest labelled SHA-384)
// is corrected. Non-hex values are dropped because they cannot be verified.
func normaliseHashes(hashes []interface{}, stats *MergeStats) []interface{} {
	var out []interface{}
	seen := map[string]bool{}
	for _, h := range hashes {
		hm, ok := h.(map[string]interface{})
		if !ok {
			continue
		}
		content, _ := hm["content"].(string)
		if !hexOnly.MatchString(content) {
			continue
		}
		alg, known := hexLen[len(content)]
		if !known {
			continue
		}
		if label, _ := hm["alg"].(string); label != alg {
			stats.HashRelabelled++
		}
		if seen[alg] {
			continue
		}
		seen[alg] = true
		out = append(out, map[string]interface{}{"alg": alg, "content": strings.ToLower(content)})
	}
	return out
}

// normaliseLicenses converts license entries to valid shapes: a valid SPDX-like
// identifier goes in license.id, anything else goes in license.name, and the
// placeholder "unknown" becomes LicenseRef-unknown.
func normaliseLicenses(lics []interface{}) []interface{} {
	var out []interface{}
	for _, lc := range lics {
		lm, ok := lc.(map[string]interface{})
		if !ok {
			continue
		}
		var id, name string
		if l, ok := lm["license"].(map[string]interface{}); ok {
			id, _ = l["id"].(string)
			name, _ = l["name"].(string)
		} else if e, ok := lm["expression"].(string); ok {
			out = append(out, map[string]interface{}{"expression": e})
			continue
		}
		switch {
		case strings.EqualFold(id, "unknown") || strings.EqualFold(name, "unknown"):
			out = append(out, map[string]interface{}{"license": map[string]interface{}{"id": "LicenseRef-unknown"}})
		case id != "" && licenseIDPattern.MatchString(id):
			out = append(out, map[string]interface{}{"license": map[string]interface{}{"id": id}})
		case id != "" || name != "":
			if id != "" && name == "" {
				name = id
			}
			out = append(out, map[string]interface{}{"license": map[string]interface{}{"name": name}})
		}
	}
	return out
}

// licenseIDs returns the set of license identifiers or names in a list, used to
// detect disagreements between engines.
func licenseIDs(lics []interface{}) []string {
	var ids []string
	for _, lc := range lics {
		lm, _ := lc.(map[string]interface{})
		l, _ := lm["license"].(map[string]interface{})
		if id, _ := l["id"].(string); id != "" {
			ids = append(ids, id)
		} else if name, _ := l["name"].(string); name != "" {
			ids = append(ids, name)
		}
	}
	return ids
}

// setProperty adds or replaces a CycloneDX property on a component.
func setProperty(c map[string]interface{}, name, value string) {
	props, _ := c["properties"].([]interface{})
	for _, p := range props {
		pm, _ := p.(map[string]interface{})
		if n, _ := pm["name"].(string); n == name {
			pm["value"] = value
			c["properties"] = props
			return
		}
	}
	c["properties"] = append(props, map[string]interface{}{"name": name, "value": value})
}

// addProperty appends a property even when the name already exists (used for
// alt-* values, which may repeat per engine).
func addProperty(c map[string]interface{}, name, value string) {
	props, _ := c["properties"].([]interface{})
	c["properties"] = append(props, map[string]interface{}{"name": name, "value": value})
}

func componentsOf(doc map[string]interface{}) []interface{} {
	comps, _ := doc["components"].([]interface{})
	return comps
}

// MergeCycloneDX merges CycloneDX documents into one. The first document is the
// base (primary). Components are matched by componentKey. Gaps in the base are
// filled from later documents, and conflicting licenses are kept as alt-
// properties. Dependency edges are unioned and deduplicated. The result is a
// CycloneDX 1.6 document that names knoxctl as its only generating tool.
func MergeCycloneDX(docs []LabeledDoc) ([]byte, MergeStats, error) {
	var stats MergeStats
	if len(docs) == 0 {
		return nil, stats, fmt.Errorf("no documents to merge")
	}

	parsed := make([]map[string]interface{}, len(docs))
	for i, d := range docs {
		var m map[string]interface{}
		if err := json.Unmarshal(d.Data, &m); err != nil {
			return nil, stats, fmt.Errorf("%s output is not valid JSON: %w", d.Label, err)
		}
		if bf, _ := m["bomFormat"].(string); bf != "CycloneDX" {
			return nil, stats, fmt.Errorf("%s output is not CycloneDX", d.Label)
		}
		parsed[i] = m
	}

	base := parsed[0]
	index := map[string]map[string]interface{}{} // key -> component in base
	refs := map[string]bool{}                    // bom-refs already used
	var merged []interface{}
	for _, raw := range componentsOf(base) {
		c, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		setOrDelete(c, "hashes", normaliseHashes(asSlice(c["hashes"]), &stats))
		setOrDelete(c, "licenses", normaliseLicenses(asSlice(c["licenses"])))
		setProperty(c, "knoxctl:source", docs[0].Label)
		k := componentKey(c)
		if _, dup := index[k]; dup {
			continue // duplicate within the base engine output
		}
		index[k] = c
		if ref, _ := c["bom-ref"].(string); ref != "" {
			refs[ref] = true
		}
		merged = append(merged, c)
	}

	// refMap maps, per later document, the bom-ref it used to the ref it has in
	// the merged output. Needed to rewrite dependency edges after renames.
	combinedDeps := map[string][]string{}
	var depOrder []string
	addDeps := func(list []interface{}, refMap map[string]string) {
		for _, raw := range list {
			dm, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}
			ref, _ := dm["ref"].(string)
			if mapped, ok := refMap[ref]; ok {
				ref = mapped
			}
			if ref == "" {
				continue
			}
			if _, seen := combinedDeps[ref]; !seen {
				depOrder = append(depOrder, ref)
				combinedDeps[ref] = nil
			}
			for _, d := range asSlice(dm["dependsOn"]) {
				ds, _ := d.(string)
				if mapped, ok := refMap[ds]; ok {
					ds = mapped
				}
				if ds != "" && !containsString(combinedDeps[ref], ds) {
					combinedDeps[ref] = append(combinedDeps[ref], ds)
				}
			}
		}
	}

	for i, doc := range parsed[1:] {
		label := docs[i+1].Label
		refMap := map[string]string{}
		for _, raw := range componentsOf(doc) {
			c, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}
			setOrDelete(c, "hashes", normaliseHashes(asSlice(c["hashes"]), &stats))
			setOrDelete(c, "licenses", normaliseLicenses(asSlice(c["licenses"])))
			oldRef, _ := c["bom-ref"].(string)
			k := componentKey(c)

			if target, ok := index[k]; ok {
				contributed := []string{}
				if len(asSlice(target["licenses"])) == 0 && len(asSlice(c["licenses"])) > 0 {
					target["licenses"] = c["licenses"]
					stats.FilledLicenses++
					contributed = append(contributed, label)
				} else if len(asSlice(c["licenses"])) > 0 {
					baseIDs := licenseIDs(asSlice(target["licenses"]))
					otherIDs := licenseIDs(asSlice(c["licenses"]))
					if strings.Join(baseIDs, ",") != strings.Join(otherIDs, ",") {
						addProperty(target, "knoxctl:alt-license", label+"="+strings.Join(otherIDs, ","))
						stats.AltValues++
					}
				}
				if len(asSlice(target["hashes"])) == 0 && len(asSlice(c["hashes"])) > 0 {
					target["hashes"] = c["hashes"]
					stats.FilledHashes++
					contributed = append(contributed, label)
				}
				if len(contributed) > 0 {
					prev := ""
					for _, p := range asSlice(target["properties"]) {
						pm, _ := p.(map[string]interface{})
						if n, _ := pm["name"].(string); n == "knoxctl:source" {
							prev, _ = pm["value"].(string)
						}
					}
					setProperty(target, "knoxctl:source", prev+","+label)
				}
				if oldRef != "" {
					if tRef, _ := target["bom-ref"].(string); tRef != "" {
						refMap[oldRef] = tRef
					}
				}
				continue
			}

			// New component: keep it, renaming the bom-ref if it collides.
			if oldRef != "" {
				newRef := oldRef
				if refs[newRef] {
					newRef = oldRef + "#" + label
				}
				c["bom-ref"] = newRef
				refs[newRef] = true
				refMap[oldRef] = newRef
			}
			setProperty(c, "knoxctl:source", label)
			index[k] = c
			merged = append(merged, c)
			stats.Added++
		}
		addDeps(asSlice(doc["dependencies"]), refMap)
	}
	// Base dependencies are added last so their refs take precedence.
	addDeps(asSlice(base["dependencies"]), nil)

	stats.Components = len(merged)

	// Start from an empty slice so an SBOM with no dependencies still
	// serialises as [] (the CycloneDX schema requires an array), not null.
	deps := []interface{}{}
	for _, ref := range depOrder {
		entry := map[string]interface{}{"ref": ref}
		if list := combinedDeps[ref]; len(list) > 0 {
			arr := make([]interface{}, 0, len(list))
			for _, d := range list {
				arr = append(arr, d)
			}
			entry["dependsOn"] = arr
		}
		deps = append(deps, entry)
	}
	stats.Dependencies = len(deps)

	base["components"] = merged
	base["dependencies"] = deps
	base["serialNumber"] = "urn:uuid:" + uuid.New().String()
	base["version"] = 1

	meta, _ := base["metadata"].(map[string]interface{})
	if meta == nil {
		meta = map[string]interface{}{}
	}
	meta["timestamp"] = time.Now().UTC().Format(time.RFC3339)
	meta["tools"] = map[string]interface{}{
		"components": []interface{}{
			map[string]interface{}{"type": "application", "name": "knoxctl", "publisher": "AccuKnox"},
		},
	}
	base["metadata"] = meta

	out, err := json.MarshalIndent(base, "", "  ")
	if err != nil {
		return nil, stats, err
	}
	return out, stats, nil
}

// setOrDelete writes a list field, or removes it when the list is empty so the
// output never contains null or [] where CycloneDX expects an absent field.
func setOrDelete(c map[string]interface{}, key string, list []interface{}) {
	if len(list) == 0 {
		delete(c, key)
		return
	}
	c[key] = list
}

func asSlice(v interface{}) []interface{} {
	s, _ := v.([]interface{})
	return s
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
