// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/accuknox/accuknox-cli-v2/pkg/bomgen"
)

func testDets() []bomgen.Detection {
	npm, _ := bomgen.StackByID("npm")
	py, _ := bomgen.StackByID("python")
	return []bomgen.Detection{
		{Stack: py, Files: []string{"a/requirements.txt", "b/requirements.txt"}},
		{Stack: npm, Files: []string{"package.json"}},
	}
}

func TestSelectStacksDefaultsToDominant(t *testing.T) {
	got, err := selectStacks(testDets(), nil)
	if err != nil || len(got) != 1 || got[0].ID != "python" {
		t.Fatalf("default = %v, %v", got, err)
	}
}

func TestSelectStacksReturnsRequestedInDetectionOrder(t *testing.T) {
	got, err := selectStacks(testDets(), []string{"npm", "python"})
	if err != nil || len(got) != 2 || got[0].ID != "python" || got[1].ID != "npm" {
		t.Fatalf("selected = %v, %v", got, err)
	}
}

func TestSelectStacksRejectsUndetectedStack(t *testing.T) {
	if _, err := selectStacks(testDets(), []string{"go"}); err == nil {
		t.Fatal("expected an error for a stack that was not detected")
	}
}

func TestStackFileName(t *testing.T) {
	if got := stackFileName("app.cdx.json", "npm"); got != "app-npm.cdx.json" {
		t.Errorf("stackFileName = %q", got)
	}
	if got := stackFileName("app", "go"); got != "app-go" {
		t.Errorf("stackFileName without extension = %q", got)
	}
}

const multiTestBOM = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"%s","version":"1.0.0","purl":"pkg:%s/%s@1.0.0"}],"dependencies":[]}`

func multiTestScan(id, label string) *stackScan {
	bom := []byte(strings.NewReplacer("%s", id).Replace(fmt.Sprintf(multiTestBOM, id+"-pkg", id, id+"-pkg")))
	return &stackScan{
		Stack:      bomgen.Stack{ID: id, Label: label},
		Tag:        id,
		BOM:        bom,
		Engine:     "sbomgen",
		Validation: map[string]interface{}{"valid": true, "skipped": true},
		Valid:      true,
		FileName:   "app.cdx.json",
	}
}

func captureComplete(t *testing.T, run func(send sendFn)) map[string]interface{} {
	t.Helper()
	var got map[string]interface{}
	run(func(event string, data interface{}) {
		if event == "complete" {
			got = data.(map[string]interface{})
		}
	})
	if got == nil {
		t.Fatal("no complete event")
	}
	return got
}

func TestSeparateLayoutSendsOneBOMPerStack(t *testing.T) {
	scans := []*stackScan{multiTestScan("npm", "JavaScript"), multiTestScan("python", "Python")}
	root := t.TempDir()
	got := captureComplete(t, func(send sendFn) { sendSeparate(send, func() {}, root, autoRequest{}, scans) })
	if _, err := json.Marshal(got); err != nil {
		t.Fatalf("separate payload does not encode: %v", err)
	}
	boms, ok := got["boms"].([]map[string]interface{})
	if !ok || len(boms) != 2 {
		t.Fatalf("boms = %#v", got["boms"])
	}
	if got["layout"] != "separate" {
		t.Errorf("layout = %v", got["layout"])
	}
	parent := filepath.Base(root)
	if boms[0]["fileName"] != parent+"-npm.cdx.json" || boms[1]["fileName"] != parent+"-python.cdx.json" {
		t.Errorf("file names = %v, %v", boms[0]["fileName"], boms[1]["fileName"])
	}
	if st, _ := boms[1]["stack"].(map[string]interface{}); st["id"] != "python" {
		t.Errorf("second BOM stack = %v", boms[1]["stack"])
	}
}

func TestCombinedLayoutMergesStacks(t *testing.T) {
	scans := []*stackScan{multiTestScan("npm", "JavaScript"), multiTestScan("python", "Python")}
	got := captureComplete(t, func(send sendFn) {
		sendCombined(context.Background(), send, func() {}, t.TempDir(), autoRequest{Format: bomgen.FormatCycloneDX}, scans)
	})
	if got["layout"] != "combined" {
		t.Errorf("layout = %v", got["layout"])
	}
	if ids, _ := got["stacks"].([]string); len(ids) != 2 {
		t.Errorf("stacks = %v", got["stacks"])
	}
	if got["count"] != 2 {
		t.Errorf("merged component count = %v, want 2", got["count"])
	}
	if _, ok := got["boms"]; ok {
		t.Error("combined output must not carry per-stack BOMs")
	}
}

func TestProjectReportsNameMainStackPerProject(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"api/requirements.txt", "api/jobs/a/requirements.txt", "web/package.json"} {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := projectReports(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Path != "api" || got[0].MainID != "python" || got[1].MainID != "npm" {
		t.Fatalf("projects = %+v", got)
	}
	if projectTag(".") != "root" || projectTag("api") != "api" {
		t.Error("projectTag")
	}
}

func TestItemTagAndParse(t *testing.T) {
	if got := itemTag(".", "go"); got != "root-go" {
		t.Errorf("root item tag = %q", got)
	}
	if got := itemTag("api", "python"); got != "api-python" {
		t.Errorf("item tag = %q", got)
	}
	path, id, ok := parseItem("api|python")
	if !ok || path != "api" || id != "python" {
		t.Errorf("parseItem = %q %q %v", path, id, ok)
	}
	if _, _, ok := parseItem("api"); ok {
		t.Error("an item without a technology must be rejected")
	}
}

func TestProjectRunnableLeavesContainerOut(t *testing.T) {
	if !projectRunnable(bomgen.Stack{ID: "npm", CDXType: "js", Engine: bomgen.EngineSbomgen}) {
		t.Error("npm should share a project run")
	}
	if !projectRunnable(bomgen.Stack{ID: "python", CDXType: "python", Engine: bomgen.EngineSbomgen}) {
		t.Error("python should share a project run")
	}
	if projectRunnable(bomgen.Stack{ID: "container", Engine: bomgen.EngineImgscan}) {
		t.Error("container must not share a project run")
	}
}
