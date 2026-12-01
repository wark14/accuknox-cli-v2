// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestIsPathArtifact(t *testing.T) {
	cases := []struct {
		name, purl string
		want       bool
	}{
		{"../protobuf", "pkg:golang/../protobuf", true},
		{"./common", "pkg:golang/./common", true},
		{"/abs/dir", "", true},
		{`C:\repo\app`, "", true},
		{"example.com/protobuf", "pkg:golang/example.com/protobuf@v0.0.0", false},
		{"lodash", "pkg:npm/lodash@4.17.21", false},
		{"@angular/core", "pkg:npm/%40angular/core@18.2.13", false},
		{"serde", "pkg:cargo/serde@1.0.200", false},
		{"unversioned-thing", "", false},
	}
	for _, c := range cases {
		comp := map[string]interface{}{"name": c.name}
		if c.purl != "" {
			comp["purl"] = c.purl
		}
		if got := IsPathArtifact(comp); got != c.want {
			t.Errorf("IsPathArtifact(%q, %q) = %v, want %v", c.name, c.purl, got, c.want)
		}
	}
}

func TestDropPathArtifactsKeepsPackagesAndCleansLinks(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
	 {"bom-ref":"a","name":"example.com/protobuf","version":"v0.0.0","purl":"pkg:golang/example.com/protobuf@v0.0.0"},
	 {"bom-ref":"b","name":"../protobuf","purl":"pkg:golang/../protobuf"}],
	 "dependencies":[{"ref":"a","dependsOn":["b"]},{"ref":"b","dependsOn":[]}]}`
	out, names, err := DropPathArtifacts([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0] != "../protobuf" {
		t.Fatalf("dropped names = %v", names)
	}
	var got map[string]interface{}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if comps := got["components"].([]interface{}); len(comps) != 1 {
		t.Errorf("components left = %d", len(comps))
	}
	deps := got["dependencies"].([]interface{})
	if len(deps) != 1 {
		t.Fatalf("dependency entries = %d, want 1 (the entry for the dropped path is removed)", len(deps))
	}
	on := deps[0].(map[string]interface{})["dependsOn"].([]interface{})
	if len(on) != 0 || strings.Contains(string(out), `"b"`) {
		t.Errorf("link to the dropped component remains: %s", out)
	}
}

func TestDropPathArtifactsLeavesCleanDocumentUnchanged(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX","components":[{"name":"lodash","purl":"pkg:npm/lodash@4.17.21"}]}`
	out, names, err := DropPathArtifacts([]byte(doc))
	if err != nil || len(names) != 0 || string(out) != doc {
		t.Errorf("clean document changed: names=%v err=%v", names, err)
	}
}
