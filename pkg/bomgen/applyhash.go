// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"strings"
)

// ApplyLockHashes enforces the hash rule on a CycloneDX document. An engine
// hash is kept only if a lock file confirms it. A component with no engine hash
// but a lock-file digest gets that digest. Everything else is left without a
// hash, so no unverified value is written. Other documents are returned unchanged.
func ApplyLockHashes(doc []byte, locks map[string]LockHash) []byte {
	var root map[string]interface{}
	if json.Unmarshal(doc, &root) != nil {
		return doc
	}
	if bf, _ := root["bomFormat"].(string); bf != "CycloneDX" {
		return doc
	}
	comps := asSlice(root["components"])
	for _, raw := range comps {
		c, _ := raw.(map[string]interface{})
		if c == nil {
			continue
		}
		name, _ := c["name"].(string)
		version, _ := c["version"].(string)
		lk, hasLock := locks[name+"@"+version]

		var kept []interface{}
		for _, hr := range asSlice(c["hashes"]) {
			hm, _ := hr.(map[string]interface{})
			content, _ := hm["content"].(string)
			if hasLock && strings.EqualFold(content, lk.Hex) {
				kept = append(kept, map[string]interface{}{"alg": lk.Alg, "content": lk.Hex})
			}
		}
		if len(kept) == 0 && hasLock {
			kept = append(kept, map[string]interface{}{"alg": lk.Alg, "content": lk.Hex})
		}
		setOrDelete(c, "hashes", kept)
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return doc
	}
	return out
}
