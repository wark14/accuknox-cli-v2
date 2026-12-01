// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"strings"
	"testing"
)

const sha256Hex = "2ebe19241dd4ec37cf3ce91b1fbffa4ceb49e2f1461e5823d6773e9fdd342295"

func decode(t *testing.T, b []byte) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	return m
}

func findComp(t *testing.T, doc map[string]interface{}, name string) map[string]interface{} {
	t.Helper()
	for _, raw := range asSlice(doc["components"]) {
		c := raw.(map[string]interface{})
		if c["name"] == name {
			return c
		}
	}
	t.Fatalf("component %q not in output", name)
	return nil
}

func propValue(c map[string]interface{}, name string) string {
	for _, p := range asSlice(c["properties"]) {
		pm := p.(map[string]interface{})
		if pm["name"] == name {
			v, _ := pm["value"].(string)
			return v
		}
	}
	return ""
}

func TestMergeCycloneDXFillsGapsAndRecordsProvenance(t *testing.T) {
	primary := `{"bomFormat":"CycloneDX","specVersion":"1.6",
	  "metadata":{"tools":{"components":[{"name":"sbomgen"}]}},
	  "components":[
	    {"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21","bom-ref":"lodash"},
	    {"type":"library","name":"other","version":"1","purl":"pkg:npm/other@1","bom-ref":"other",
	     "licenses":[{"license":{"id":"unknown"}}]}
	  ],
	  "dependencies":[{"ref":"lodash","dependsOn":[]}]}`
	secondary := `{"bomFormat":"CycloneDX","specVersion":"1.6",
	  "components":[
	    {"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21","bom-ref":"lodash",
	     "licenses":[{"license":{"id":"MIT"}}],
	     "hashes":[{"alg":"SHA-384","content":"` + sha256Hex + `"}]},
	    {"type":"library","name":"added","version":"2","purl":"pkg:npm/added@2","bom-ref":"added"}
	  ],
	  "dependencies":[{"ref":"lodash","dependsOn":["added"]},{"ref":"lodash","dependsOn":["added"]}]}`

	out, stats, err := MergeCycloneDX([]LabeledDoc{
		{Label: LabelPrimary, Data: []byte(primary)},
		{Label: LabelSecondary, Data: []byte(secondary)},
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := decode(t, out)

	lodash := findComp(t, doc, "lodash")
	if got := asSlice(lodash["licenses"]); len(got) != 1 {
		t.Errorf("lodash license not filled from secondary: %v", lodash["licenses"])
	}
	hashes := asSlice(lodash["hashes"])
	if len(hashes) != 1 {
		t.Fatalf("lodash hashes = %v", hashes)
	}
	if h := hashes[0].(map[string]interface{}); h["alg"] != "SHA-256" {
		t.Errorf("64-hex digest must be labelled SHA-256, got %v", h["alg"])
	}
	if stats.HashRelabelled != 1 {
		t.Errorf("HashRelabelled = %d, want 1", stats.HashRelabelled)
	}
	if src := propValue(lodash, "knoxctl:source"); src != "primary,secondary" {
		t.Errorf("knoxctl:source = %q, want primary,secondary", src)
	}

	added := findComp(t, doc, "added")
	if src := propValue(added, "knoxctl:source"); src != "secondary" {
		t.Errorf("added component source = %q, want secondary", src)
	}

	other := findComp(t, doc, "other")
	if _, present := other["licenses"]; !present {
		t.Error("placeholder license was dropped entirely")
	}
	lic := asSlice(other["licenses"])[0].(map[string]interface{})["license"].(map[string]interface{})
	if lic["id"] != "LicenseRef-unknown" {
		t.Errorf("unknown license must become LicenseRef-unknown, got %v", lic)
	}

	// Dependencies are deduplicated: one entry for lodash with one edge.
	deps := asSlice(doc["dependencies"])
	count := 0
	for _, d := range deps {
		dm := d.(map[string]interface{})
		if dm["ref"] == "lodash" {
			count++
			if got := asSlice(dm["dependsOn"]); len(got) != 1 {
				t.Errorf("lodash dependsOn = %v, want one deduped edge", got)
			}
		}
	}
	if count != 1 {
		t.Errorf("lodash dependency entries = %d, want 1", count)
	}

	tools := doc["metadata"].(map[string]interface{})["tools"].(map[string]interface{})
	tc := asSlice(tools["components"])
	if len(tc) != 1 || tc[0].(map[string]interface{})["name"] != "knoxctl" {
		t.Errorf("metadata tools must list only knoxctl, got %v", tc)
	}
	if strings.Contains(string(out), "sbomgen") {
		t.Error("engine name leaked into merged BOM")
	}
}

func TestMergeCycloneDXKeepsConflictingLicenseAsAlt(t *testing.T) {
	a := `{"bomFormat":"CycloneDX","components":[{"type":"library","name":"x","version":"1","purl":"pkg:golang/x@1","licenses":[{"license":{"id":"MIT"}}]}]}`
	b := `{"bomFormat":"CycloneDX","components":[{"type":"library","name":"x","version":"1","purl":"pkg:golang/x@1","licenses":[{"license":{"id":"Apache-2.0"}}]}]}`
	out, stats, err := MergeCycloneDX([]LabeledDoc{{LabelPrimary, []byte(a)}, {LabelSecondary, []byte(b)}})
	if err != nil {
		t.Fatal(err)
	}
	x := findComp(t, decode(t, out), "x")
	if alt := propValue(x, "knoxctl:alt-license"); alt != "secondary=Apache-2.0" {
		t.Errorf("alt license = %q", alt)
	}
	if stats.AltValues != 1 {
		t.Errorf("AltValues = %d, want 1", stats.AltValues)
	}
}

func TestMergeCycloneDXRejectsNonCycloneDX(t *testing.T) {
	_, _, err := MergeCycloneDX([]LabeledDoc{{LabelPrimary, []byte(`{"spdxVersion":"SPDX-2.3"}`)}})
	if err == nil {
		t.Error("expected error for SPDX input")
	}
}

const spdxA = `{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"a",
 "documentNamespace":"https://x/a","creationInfo":{"created":"2024-01-01T00:00:00Z","creators":["Tool: a"]},
 "packages":[{"SPDXID":"SPDXRef-P1","name":"lodash","versionInfo":"4.17.21","downloadLocation":"NOASSERTION",
   "licenseConcluded":"NOASSERTION","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/lodash@4.17.21"}]}],
 "relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-P1"}]}`

const spdxB = `{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"b",
 "documentNamespace":"https://x/b","creationInfo":{"created":"2024-01-01T00:00:00Z","creators":["Tool: b"]},
 "packages":[{"SPDXID":"SPDXRef-P1","name":"lodash","versionInfo":"4.17.21","downloadLocation":"NOASSERTION",
   "licenseConcluded":"MIT","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/lodash@4.17.21"}]},
   {"SPDXID":"SPDXRef-P1","name":"added","versionInfo":"2","downloadLocation":"NOASSERTION"}],
 "relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-P1"}]}`

func TestMergeSPDXDedupesAndRenamesIDs(t *testing.T) {
	out, _, err := MergeSPDX([]LabeledDoc{{LabelPrimary, []byte(spdxA)}, {LabelSecondary, []byte(spdxB)}})
	if err != nil {
		t.Fatal(err)
	}
	doc := decode(t, out)
	pkgs := asSlice(doc["packages"])
	if len(pkgs) != 2 {
		t.Fatalf("packages = %d, want 2 (lodash deduped, added kept)", len(pkgs))
	}
	lodash := pkgs[0].(map[string]interface{})
	if lodash["licenseConcluded"] != "MIT" {
		t.Errorf("lodash license not filled: %v", lodash["licenseConcluded"])
	}
	added := pkgs[1].(map[string]interface{})
	if added["SPDXID"] == "SPDXRef-P1" {
		t.Error("colliding SPDXID was not renamed")
	}
	if errs := ValidateSPDXJSON(out); len(errs) != 0 {
		t.Errorf("merged SPDX failed validation: %v", errs)
	}
	if doc["name"] != "a" {
		t.Errorf("document name should come from the primary, got %v", doc["name"])
	}
}

func TestValidateSPDXFlagsBrokenDocument(t *testing.T) {
	bad := `{"spdxVersion":"SPDX-1.0","SPDXID":"x","packages":[{"SPDXID":"SPDXRef-A","name":"a"}],
	  "relationships":[{"spdxElementId":"SPDXRef-A","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-Missing"}]}`
	errs := ValidateSPDXJSON([]byte(bad))
	if len(errs) < 4 {
		t.Errorf("expected several errors, got %v", errs)
	}
	joined := strings.Join(errs, "\n")
	for _, want := range []string{"spdxVersion", "SPDXRef-Missing", "downloadLocation"} {
		if !strings.Contains(joined, want) {
			t.Errorf("errors missing %q: %v", want, errs)
		}
	}
}
