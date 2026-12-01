// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"testing"
)

func TestNameBOMSetsNameAndDescription(t *testing.T) {
	doc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"x"}}}`)
	out := NameBOM(doc, "kubearmor-api", "Projects: api, svc")
	var got map[string]interface{}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	comp := got["metadata"].(map[string]interface{})["component"].(map[string]interface{})
	if comp["name"] != "kubearmor-api" || comp["description"] != "Projects: api, svc" {
		t.Errorf("component = %v", comp)
	}
}

func TestMergeEnrichOverridesOnlyNonEmpty(t *testing.T) {
	base := EnrichParams{SupplierName: "Shared", Criticality: "High", TimestampNow: true}
	over := EnrichParams{SupplierName: "Team A", Notes: "per BOM", TimestampNow: false}
	got := MergeEnrich(base, over)
	if got.SupplierName != "Team A" || got.Criticality != "High" || got.Notes != "per BOM" || !got.TimestampNow {
		t.Errorf("merged = %+v", got)
	}
}
