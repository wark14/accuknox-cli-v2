// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"strings"
	"testing"
)

const splitDoc = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
 {"bom-ref":"a","name":"lodash","purl":"pkg:npm/lodash@4.17.21"},
 {"bom-ref":"b","name":"requests","purl":"pkg:pypi/requests@2.31.0"},
 {"bom-ref":"c","name":"express","purl":"pkg:npm/express@4.19.2"}],
 "dependencies":[{"ref":"a","dependsOn":["c","b"]},{"ref":"b","dependsOn":[]},{"ref":"c","dependsOn":[]}]}`

func TestSplitKeepsOnlyTheTechnology(t *testing.T) {
	out, n := SplitCycloneDXByPurl([]byte(splitDoc), []string{"npm"})
	if n != 2 {
		t.Fatalf("kept %d components, want 2", n)
	}
	s := string(out)
	if strings.Contains(s, "requests") {
		t.Error("python component leaked into the npm split")
	}
	var got map[string]interface{}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	deps := got["dependencies"].([]interface{})
	on := deps[0].(map[string]interface{})["dependsOn"].([]interface{})
	if len(on) != 1 || on[0] != "c" {
		t.Errorf("link to a removed component kept: %v", on)
	}
}

func TestGeneratorArgsUseOneRunForSeveralTypes(t *testing.T) {
	args := strings.Join(GeneratorArgs([]string{"js", "python"}, "/proj", "/out.json", []string{"**/_results"}, false), " ")
	if !strings.Contains(args, "-t js -t python") || !strings.Contains(args, "--no-install-deps") || !strings.HasSuffix(args, "/proj") {
		t.Errorf("args = %s", args)
	}
	if a := strings.Join(GeneratorArgs([]string{"js"}, "/p", "/o", nil, true), " "); !strings.Contains(a, "--install-deps") {
		t.Errorf("install flag missing: %s", a)
	}
}

func TestDefaultExcludesReachTheGenerator(t *testing.T) {
	ex := WithDefaultExcludes([]string{"custom/**", "_results"})
	args := strings.Join(GeneratorArgs([]string{"js"}, "/p", "/o", ex, false), " ")
	for _, want := range []string{"--exclude **/_results/**", "--exclude **/bower_components", "--exclude **/wwwroot/lib/**", "--exclude custom/**"} {
		if !strings.Contains(args, want) {
			t.Errorf("missing %q in %s", want, args)
		}
	}
	if strings.Count(args, "**/_results") != 2 {
		t.Errorf("duplicate user exclude was not removed: %s", args)
	}
}

func TestDefaultExcludesOnEveryEngine(t *testing.T) {
	s := Stack{ID: "npm", CDXType: "js", Engine: EngineSbomgen}
	args, err := EngineArgsOpts(EngineSbomgen, s, "/src", FormatCycloneDX, "/o.json", WithDefaultExcludes(nil), false)
	if err != nil || !strings.Contains(strings.Join(args, " "), "--exclude **/_results") || strings.Contains(strings.Join(args, " "), "node_modules") {
		t.Errorf("sbomgen args missing defaults: %v %v", args, err)
	}
	img, err := EngineArgsOpts(EngineImgscan, stackOf(t, "container"), "/src", FormatCycloneDX, "/o.json", WithDefaultExcludes(nil), false)
	if err != nil || !strings.Contains(strings.Join(img, " "), "--skip-dirs **/_results") {
		t.Errorf("imgscan args missing defaults: %v %v", img, err)
	}
}
