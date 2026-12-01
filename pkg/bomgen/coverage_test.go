// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import "testing"

const coverageDoc = `{"bomFormat":"CycloneDX","specVersion":"1.6",
 "metadata":{"timestamp":"2026-01-01T00:00:00Z","authors":[{"name":"AccuKnox"}],
   "component":{"name":"app","version":"1.0","properties":[{"name":"certin:criticality","value":"High"}]}},
 "components":[
   {"name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21","licenses":[{"license":{"id":"MIT"}}],
    "hashes":[{"alg":"SHA-512","content":"ab"}]},
   {"name":"bare","version":"1"}],
 "dependencies":[{"ref":"lodash","dependsOn":["bare"]},{"ref":"bare"}]}`

func TestComputeCoverageCertIn(t *testing.T) {
	cov := ComputeCoverage([]byte(coverageDoc))
	if cov == nil {
		t.Fatal("nil coverage for CycloneDX")
	}
	present := map[string]bool{}
	for _, it := range cov.CertIn {
		present[it.Element] = it.Present
	}
	if !present["Timestamp"] || !present["Author"] || !present["Criticality"] {
		t.Errorf("expected Timestamp, Author, Criticality filled: %+v", cov.CertIn)
	}
	if present["Supplier"] || present["Hash"] {
		t.Errorf("Supplier and Hash must be empty: %+v", cov.CertIn)
	}
	if cov.CertInTotal != len(cov.CertIn) {
		t.Errorf("total %d != items %d", cov.CertInTotal, len(cov.CertIn))
	}
}

func TestComputeCoveragePerComponentAndDeps(t *testing.T) {
	cov := ComputeCoverage([]byte(coverageDoc))
	if cov.Components != 2 || len(cov.PerComponent) != 2 {
		t.Fatalf("components = %d / %d", cov.Components, len(cov.PerComponent))
	}
	lodash := cov.PerComponent[0]
	if lodash.Filled != 5 { // name, version, licenses, hashes, purl
		t.Errorf("lodash filled = %d, want 5 (%v)", lodash.Filled, lodash.Missing)
	}
	bare := cov.PerComponent[1]
	if bare.Filled != 2 { // name, version
		t.Errorf("bare filled = %d, want 2", bare.Filled)
	}
	for _, f := range cov.Fields {
		if f.Field == "purl" && f.Filled != 1 {
			t.Errorf("purl field count = %d, want 1", f.Filled)
		}
	}
	if len(cov.Dependencies) != 2 || cov.Dependencies[0].DependsOn != 1 {
		t.Errorf("dependencies = %+v", cov.Dependencies)
	}
}

func TestComputeCoverageRejectsSPDX(t *testing.T) {
	if ComputeCoverage([]byte(`{"spdxVersion":"SPDX-2.3"}`)) != nil {
		t.Error("SPDX input must return nil coverage")
	}
}

func TestComputeCoverageCertInValuesAndGroups(t *testing.T) {
	cov := ComputeCoverage([]byte(coverageDoc))
	byName := map[string]CertInItem{}
	for _, it := range cov.CertIn {
		byName[it.Element] = it
	}
	if got := byName["Timestamp"]; got.Value != "2026-01-01T00:00:00Z" || got.Group != GroupDerived {
		t.Errorf("timestamp item = %+v", got)
	}
	if got := byName["Author"]; got.Value != "AccuKnox" {
		t.Errorf("author value = %q", got.Value)
	}
	if got := byName["Unique identifier"]; got.Value != "" || got.Present {
		t.Errorf("app has no purl, got %+v", got)
	}
	if got := byName["Component dependencies"]; got.Value != "2 entries" || !got.Present {
		t.Errorf("dependencies item = %+v", got)
	}
	if got := byName["Criticality"]; got.Value != "High" || got.Group != GroupProvided {
		t.Errorf("criticality item = %+v", got)
	}
	if got := byName["Vulnerabilities"]; got.Present || got.Group != GroupProvided {
		t.Errorf("vulnerabilities item = %+v", got)
	}
	lodash := cov.PerComponent[0]
	if len(lodash.Licenses) != 1 || lodash.Licenses[0] != "MIT" {
		t.Errorf("lodash licences = %v", lodash.Licenses)
	}
	if len(lodash.Hashes) != 1 || lodash.Hashes[0] != "SHA-512 ab" {
		t.Errorf("lodash hashes = %v", lodash.Hashes)
	}
	if lodash.Purl != "pkg:npm/lodash@4.17.21" {
		t.Errorf("lodash purl = %q", lodash.Purl)
	}
}

func TestComputeCoverageSourceFileAndEcosystem(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
	 {"name":"lodash","purl":"pkg:npm/lodash@4.17.21","properties":[{"name":"SrcFile","value":"/work/app/package-lock.json"}]},
	 {"name":"serde","purl":"pkg:cargo/serde@1.0.200","properties":[{"name":"syft:location:0:path","value":"/Cargo.lock"}]},
	 {"name":"bare","purl":"pkg:golang/example.com/x@1.0.0"}]}`
	cov := ComputeCoverage([]byte(doc))
	if cov.PerComponent[0].SourceFile != "/work/app/package-lock.json" || cov.PerComponent[0].Ecosystem != "npm" {
		t.Errorf("npm component = %+v", cov.PerComponent[0])
	}
	if cov.PerComponent[1].SourceFile != "/Cargo.lock" || cov.PerComponent[1].Ecosystem != "cargo" {
		t.Errorf("cargo component = %+v", cov.PerComponent[1])
	}
	if cov.PerComponent[2].SourceFile != "" || cov.PerComponent[2].Ecosystem != "golang" {
		t.Errorf("unrecorded component = %+v", cov.PerComponent[2])
	}
	RelativeSourceFiles(cov, "/work/app")
	if cov.PerComponent[0].SourceFile != "package-lock.json" {
		t.Errorf("relative npm path = %q", cov.PerComponent[0].SourceFile)
	}
	if cov.PerComponent[1].SourceFile != "Cargo.lock" {
		t.Errorf("syft path = %q", cov.PerComponent[1].SourceFile)
	}
}

func TestRelativeSourceFilesWithTmpRoot(t *testing.T) {
	root := "/tmp/scan/project/samples/npm"
	cov := &Coverage{PerComponent: []ComponentCoverage{
		{SourceFile: root + "/package-lock.json"},
		{SourceFile: "tmp/scan/project/samples/npm/package-lock.json"},
	}}
	RelativeSourceFiles(cov, root)
	for i, c := range cov.PerComponent {
		if c.SourceFile != "package-lock.json" {
			t.Errorf("component %d relative = %q", i, c.SourceFile)
		}
	}
}
