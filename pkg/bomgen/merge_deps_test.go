// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"testing"
)

// A merge of documents that have no dependency entries must still emit an
// array for "dependencies"; the CycloneDX schema rejects null.
func TestMergeWithoutDependenciesEmitsArray(t *testing.T) {
	doc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"a","version":"1","purl":"pkg:npm/a@1"}]}`)
	out, _, err := MergeCycloneDX([]LabeledDoc{{Label: "x", Data: doc}})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	deps, ok := m["dependencies"].([]interface{})
	if !ok {
		t.Fatalf("dependencies is %T (%v), want array", m["dependencies"], m["dependencies"])
	}
	if len(deps) != 0 {
		t.Fatalf("expected no dependency entries, got %d", len(deps))
	}
}
