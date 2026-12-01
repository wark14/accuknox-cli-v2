// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"strings"
	"testing"
)

func TestApplyLockHashes(t *testing.T) {
	doc := []byte(`{"bomFormat":"CycloneDX","components":[
	  {"name":"a","version":"1","hashes":[{"alg":"SHA-384","content":"ffff"}]},
	  {"name":"b","version":"2","hashes":[{"alg":"SHA-256","content":"aabb"}]},
	  {"name":"c","version":"3"}]}`)
	locks := map[string]LockHash{
		"a@1": {Alg: "SHA-256", Hex: "cc"},
		"b@2": {Alg: "SHA-256", Hex: "aabb"},
		"c@3": {Alg: "SHA-512", Hex: "dd"},
	}
	out := string(ApplyLockHashes(doc, locks))
	if strings.Contains(out, "ffff") {
		t.Error("unverified engine hash must be dropped")
	}
	if !strings.Contains(out, `"content": "cc"`) {
		t.Error("lock digest must replace an unverified engine hash")
	}
	if !strings.Contains(out, `"content": "aabb"`) {
		t.Error("verified engine hash must be kept")
	}
	if !strings.Contains(out, `"content": "dd"`) {
		t.Error("lock digest must be added when the engine gave none")
	}
}
