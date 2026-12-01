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
	args := strings.Join(GeneratorArgs([]string{"js", "python"}, "/proj", "/out.json", false), " ")
	if !strings.Contains(args, "-t js -t python") || !strings.Contains(args, "--no-install-deps") || !strings.HasSuffix(args, "/proj") {
		t.Errorf("args = %s", args)
	}
	if a := strings.Join(GeneratorArgs([]string{"js"}, "/p", "/o", true), " "); !strings.Contains(a, "--install-deps") {
		t.Errorf("install flag missing: %s", a)
	}
}
