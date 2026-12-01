// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"bytes"
	"encoding/json"
	"strings"
)

// engineDefaultAuthors are author names that the generator writes into
// metadata.authors on its own. They are not the author of the SBOM and are
// removed from the final document.
var engineDefaultAuthors = []string{"OWASP Foundation"}

// NormaliseAuthors removes engine-default authors from a CycloneDX document's
// metadata.authors. If no author is left, the fallback is written so the SBOM
// always names its author. Other documents, and documents that cannot be
// parsed, are returned unchanged.
func NormaliseAuthors(doc []byte, fallback string) []byte {
	var root map[string]interface{}
	if json.Unmarshal(doc, &root) != nil {
		return doc
	}
	if bf, _ := root["bomFormat"].(string); bf != "CycloneDX" {
		return doc
	}
	meta, _ := root["metadata"].(map[string]interface{})
	if meta == nil {
		meta = map[string]interface{}{}
		root["metadata"] = meta
	}
	kept := []interface{}{}
	for _, raw := range asSlice(meta["authors"]) {
		a, _ := raw.(map[string]interface{})
		name, _ := a["name"].(string)
		if isEngineDefaultAuthor(name) {
			continue
		}
		kept = append(kept, raw)
	}
	if len(kept) == 0 && fallback != "" {
		kept = append(kept, map[string]interface{}{"name": fallback})
	}
	if len(kept) > 0 {
		meta["authors"] = kept
	} else {
		delete(meta, "authors")
	}
	// The generator's tool entry carries its own group and publisher. The SBOM
	// names knoxctl as its only tool, published by AccuKnox.
	meta["tools"] = map[string]interface{}{
		"components": []interface{}{
			map[string]interface{}{"type": "application", "name": "knoxctl", "publisher": "AccuKnox"},
		},
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return doc
	}
	// The generator also names itself in annotation blocks (for example
	// annotator.component.authors). Those carry the same engine default, so the
	// name is replaced everywhere in the document, not only in metadata.
	for _, d := range engineDefaultAuthors {
		out = bytes.ReplaceAll(out, []byte(`"`+d+`"`), []byte(`"AccuKnox"`))
	}
	out = bytes.ReplaceAll(out, []byte(`"@cyclonedx"`), []byte(`"accuknox"`))
	return out
}

func isEngineDefaultAuthor(name string) bool {
	for _, d := range engineDefaultAuthors {
		if strings.EqualFold(strings.TrimSpace(name), d) {
			return true
		}
	}
	return false
}
