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
	  {"name":"c","version":"3"},
	  {"name":"d","version":"4","hashes":[{"alg":"SHA-256","content":"1234"}]}]}`)
	locks := map[string]LockHash{
		"a@1": {Alg: "SHA-256", Hex: "cc"},
		"b@2": {Alg: "SHA-256", Hex: "aabb"},
		"c@3": {Alg: "SHA-512", Hex: "dd"},
	}
	out := string(ApplyLockHashes(doc, locks))
	if !strings.Contains(out, `"content": "ffff"`) {
		t.Error("scanner hash must be kept even when no lock file confirms it")
	}
	if !strings.Contains(out, `"content": "cc"`) {
		t.Error("lock digest must be added when it differs from the scanner's")
	}
	if !strings.Contains(out, `"content": "dd"`) {
		t.Error("lock digest must be added when the scanner gave none")
	}
	if !strings.Contains(out, `"content": "aabb"`) {
		t.Error("confirmed scanner hash must be kept")
	}
	if !strings.Contains(out, `"content": "1234"`) {
		t.Error("unconfirmed scanner hash must be kept")
	}
	if strings.Count(out, `"name": "`+HashVerifiedProperty+`"`) != 4 {
		t.Errorf("every component with a hash needs the verified flag, got:\n%s", out)
	}
	if !strings.Contains(out, `"value": "false"`) {
		t.Error("the unconfirmed component must be marked false")
	}
}

func TestUnverifiedHashIsNotCountedAsFilled(t *testing.T) {
	doc := []byte(`{"bomFormat":"CycloneDX","components":[
	  {"name":"d","version":"4","purl":"pkg:npm/d@4","hashes":[{"alg":"SHA-256","content":"1234"}]}]}`)
	out := ApplyLockHashes(doc, map[string]LockHash{})
	cov := ComputeCoverage(out)
	if len(cov.PerComponent) != 1 || !containsString(cov.PerComponent[0].Missing, "hashes") {
		t.Errorf("unverified hash must count as missing: %+v", cov.PerComponent)
	}
}
