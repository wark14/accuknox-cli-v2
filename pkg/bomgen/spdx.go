// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// MergeSPDX merges SPDX 2.x JSON documents into one. The first document is the
// base. Packages are matched by purl, then by name and version. Duplicate
// SPDXIDs from later documents are renamed, and relationships are rewritten and
// deduplicated. Each package records its provenance in an annotation.
func MergeSPDX(docs []LabeledDoc) ([]byte, MergeStats, error) {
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
		if v, _ := m["spdxVersion"].(string); !strings.HasPrefix(v, "SPDX-") {
			return nil, stats, fmt.Errorf("%s output is not SPDX", d.Label)
		}
		parsed[i] = m
	}

	base := parsed[0]
	ids := map[string]bool{"SPDXRef-DOCUMENT": true}
	byKey := map[string]map[string]interface{}{}
	var packages []interface{}
	now := time.Now().UTC().Format(time.RFC3339)

	annotate := func(p map[string]interface{}, label string) {
		anns, _ := p["annotations"].([]interface{})
		p["annotations"] = append(anns, map[string]interface{}{
			"annotationDate": now,
			"annotationType": "OTHER",
			"annotator":      "Tool: knoxctl",
			"comment":        "knoxctl:source=" + label,
		})
	}

	// refMapOf[i] maps document i's SPDXIDs to the merged SPDXIDs.
	refMaps := make([]map[string]string, len(parsed))

	for i, doc := range parsed {
		refMaps[i] = map[string]string{}
		for _, raw := range asSlice(doc["packages"]) {
			p, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}
			oldID, _ := p["SPDXID"].(string)
			key := spdxKey(p)

			if target, found := byKey[key]; found {
				if i > 0 {
					fillSPDXLicense(target, p, &stats)
				}
				tid, _ := target["SPDXID"].(string)
				refMaps[i][oldID] = tid
				continue
			}

			newID := oldID
			if newID == "" || ids[newID] {
				newID = fmt.Sprintf("SPDXRef-%s-%d", docs[i].Label, len(packages)+1)
			}
			ids[newID] = true
			p["SPDXID"] = newID
			refMaps[i][oldID] = newID
			annotate(p, docs[i].Label)
			byKey[key] = p
			packages = append(packages, p)
			stats.Added++
		}
	}
	stats.Components = len(packages)

	// Relationships: rewrite endpoints, drop duplicates.
	var rels []interface{}
	seenRel := map[string]bool{}
	for i, doc := range parsed {
		list := asSlice(doc["relationships"])
		for _, raw := range list {
			r, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}
			from, _ := r["spdxElementId"].(string)
			to, _ := r["relatedSpdxElement"].(string)
			typ, _ := r["relationshipType"].(string)
			from = mapID(refMaps[i], from)
			to = mapID(refMaps[i], to)
			k := from + "|" + typ + "|" + to
			if seenRel[k] {
				continue
			}
			seenRel[k] = true
			rels = append(rels, map[string]interface{}{
				"spdxElementId":      from,
				"relationshipType":   typ,
				"relatedSpdxElement": to,
			})
		}
	}
	stats.Dependencies = len(rels)

	base["packages"] = packages
	base["relationships"] = rels
	base["documentNamespace"] = "https://accuknox.com/spdx/" + uuid.New().String()
	base["creationInfo"] = map[string]interface{}{
		"created":  now,
		"creators": []interface{}{"Tool: knoxctl"},
	}
	if descr := asSlice(base["documentDescribes"]); len(descr) > 0 {
		var mapped []interface{}
		for _, d := range descr {
			s, _ := d.(string)
			mapped = append(mapped, mapID(refMaps[0], s))
		}
		base["documentDescribes"] = mapped
	}

	out, err := json.MarshalIndent(base, "", "  ")
	if err != nil {
		return nil, stats, err
	}
	return out, stats, nil
}

// spdxKey identifies an SPDX package across documents: purl first, then name
// and version.
func spdxKey(p map[string]interface{}) string {
	for _, r := range asSlice(p["externalRefs"]) {
		rm, _ := r.(map[string]interface{})
		if rt, _ := rm["referenceType"].(string); rt == "purl" {
			if loc, _ := rm["referenceLocator"].(string); loc != "" {
				return "purl:" + loc
			}
		}
	}
	name, _ := p["name"].(string)
	version, _ := p["versionInfo"].(string)
	return "nv:" + name + "|" + version
}

// fillSPDXLicense copies a license from a later document when the base has
// NOASSERTION or nothing.
func fillSPDXLicense(target, other map[string]interface{}, stats *MergeStats) {
	tl, _ := target["licenseConcluded"].(string)
	ol, _ := other["licenseConcluded"].(string)
	if (tl == "" || tl == "NOASSERTION") && ol != "" && ol != "NOASSERTION" {
		target["licenseConcluded"] = ol
		stats.FilledLicenses++
	}
	td, _ := target["licenseDeclared"].(string)
	od, _ := other["licenseDeclared"].(string)
	if (td == "" || td == "NOASSERTION") && od != "" && od != "NOASSERTION" {
		target["licenseDeclared"] = od
	}
}

func mapID(m map[string]string, id string) string {
	if mapped, ok := m[id]; ok {
		return mapped
	}
	return id
}

// ValidateSPDXJSON checks an SPDX 2.x JSON document for the structural rules
// that are most often broken: required document fields, unique SPDXIDs, and
// relationships that point at known elements. It returns one message per
// problem; an empty slice means the document passed. It is not a full
// JSON-schema validation (see open items).
func ValidateSPDXJSON(data []byte) []string {
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		return []string{"document is not valid JSON: " + err.Error()}
	}
	var errs []string
	if v, _ := doc["spdxVersion"].(string); !strings.HasPrefix(v, "SPDX-2.") {
		errs = append(errs, "spdxVersion must be SPDX-2.x")
	}
	if v, _ := doc["dataLicense"].(string); v == "" {
		errs = append(errs, "dataLicense is missing")
	}
	if v, _ := doc["SPDXID"].(string); v != "SPDXRef-DOCUMENT" {
		errs = append(errs, "SPDXID must be SPDXRef-DOCUMENT")
	}
	if v, _ := doc["name"].(string); v == "" {
		errs = append(errs, "name is missing")
	}
	if v, _ := doc["documentNamespace"].(string); v == "" {
		errs = append(errs, "documentNamespace is missing")
	}
	ci, _ := doc["creationInfo"].(map[string]interface{})
	if ci == nil {
		errs = append(errs, "creationInfo is missing")
	} else {
		if v, _ := ci["created"].(string); v == "" {
			errs = append(errs, "creationInfo.created is missing")
		}
		if len(asSlice(ci["creators"])) == 0 {
			errs = append(errs, "creationInfo.creators is empty")
		}
	}

	known := map[string]bool{"SPDXRef-DOCUMENT": true}
	seen := map[string]bool{}
	for _, raw := range asSlice(doc["packages"]) {
		p, _ := raw.(map[string]interface{})
		id, _ := p["SPDXID"].(string)
		name, _ := p["name"].(string)
		switch {
		case id == "":
			errs = append(errs, fmt.Sprintf("package %q has no SPDXID", name))
			continue
		case !strings.HasPrefix(id, "SPDXRef-"):
			errs = append(errs, fmt.Sprintf("SPDXID %q must start with SPDXRef-", id))
		case seen[id]:
			errs = append(errs, fmt.Sprintf("duplicate SPDXID %q", id))
		}
		seen[id] = true
		known[id] = true
		if name == "" {
			errs = append(errs, fmt.Sprintf("package %s has no name", id))
		}
		if v, _ := p["downloadLocation"].(string); v == "" {
			errs = append(errs, fmt.Sprintf("package %s has no downloadLocation", id))
		}
	}
	for _, raw := range asSlice(doc["relationships"]) {
		r, _ := raw.(map[string]interface{})
		from, _ := r["spdxElementId"].(string)
		to, _ := r["relatedSpdxElement"].(string)
		if !known[from] {
			errs = append(errs, "relationship source "+from+" is not a known element")
		}
		if !known[to] {
			errs = append(errs, "relationship target "+to+" is not a known element")
		}
	}
	return errs
}
