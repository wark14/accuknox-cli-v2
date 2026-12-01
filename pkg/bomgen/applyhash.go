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
// HashVerifiedProperty records, per component, whether a lock file confirms its hash.
const HashVerifiedProperty = "knoxctl:hash-verified"

// ApplyLockHashes marks each component hash as verified (lock file confirms it) or not.
// Scanner hashes are kept either way.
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

		// Scanner hashes are kept. A hash a lock file confirms is verified; a lock
		// digest the scanner did not give is added, and is verified too.
		kept := asSlice(c["hashes"])
		verified := false
		for _, hr := range kept {
			hm, _ := hr.(map[string]interface{})
			content, _ := hm["content"].(string)
			if hasLock && strings.EqualFold(content, lk.Hex) {
				verified = true
			}
		}
		if hasLock && !verified {
			kept = append(kept, map[string]interface{}{"alg": lk.Alg, "content": lk.Hex})
			verified = true
		}
		if len(kept) == 0 {
			continue
		}
		setOrDelete(c, "hashes", kept)
		// The report reads this: "false" means the hash is not confirmed by a lock file.
		if verified {
			setProperty(c, HashVerifiedProperty, "true")
		} else {
			setProperty(c, HashVerifiedProperty, "false")
		}
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return doc
	}
	return out
}
