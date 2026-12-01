// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/accuknox/accuknox-cli-v2/pkg/bomgen"
)

func fixtureRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"package.json":      `{"name":"x"}`,
		"package-lock.json": `{"packages":{"":{},"node_modules/a":{}}}`,
		"svc/go.mod":        "module x\n",
	}
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestSBOMDetectEndpoint(t *testing.T) {
	root := fixtureRoot(t)
	s := &Server{}
	body := strings.NewReader(`{"path":"` + root + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/sbom/detect", body)
	rec := httptest.NewRecorder()
	s.handleSBOMDetect(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Dominant string `json:"dominant"`
		Stacks   []struct {
			ID          string                `json:"id"`
			Engine      string                `json:"engine"`
			LockEntries int                   `json:"lockEntries"`
			Prereqs     []bomgen.PrereqStatus `json:"prereqs"`
		} `json:"stacks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Dominant != "npm" {
		t.Errorf("dominant = %q, want npm (two npm files vs one go file)", resp.Dominant)
	}
	var npm, goStack bool
	for _, st := range resp.Stacks {
		switch st.ID {
		case "npm":
			npm = true
			if st.LockEntries != 1 {
				t.Errorf("npm lock entries = %d, want 1", st.LockEntries)
			}
			if len(st.Prereqs) == 0 {
				t.Error("npm prerequisites missing from response")
			}
		case "go":
			goStack = true
		}
	}
	if !npm || !goStack {
		t.Errorf("stacks missing: npm=%v go=%v", npm, goStack)
	}
}

func TestSBOMDetectRejectsMissingPath(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/sbom/detect", strings.NewReader(`{"path":"/no/such/dir/xyz"}`))
	rec := httptest.NewRecorder()
	s.handleSBOMDetect(rec, req)
	if !strings.Contains(rec.Body.String(), "path not found") {
		t.Errorf("expected path error, got %s", rec.Body.String())
	}
}

func TestCacheKeyChangesWhenLockfileChanges(t *testing.T) {
	root := fixtureRoot(t)
	req := autoRequest{Mode: "auto", Format: bomgen.FormatCycloneDX}
	dets, err := bomgen.Detect(root)
	if err != nil {
		t.Fatal(err)
	}
	stack := bomgen.Stack{}
	for _, d := range dets {
		if d.Stack.ID == "npm" {
			stack = d.Stack
		}
	}
	k1 := cacheKey(root, stack, req, dets)
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(`{"packages":{"":{},"node_modules/b":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	k2 := cacheKey(root, stack, req, dets)
	if k1 == k2 {
		t.Error("cache key did not change after the lock file changed")
	}
	req.Mode = "full"
	if cacheKey(root, stack, req, dets) == k2 {
		t.Error("cache key must differ between auto and full modes")
	}
}

func TestOutputFileNameMarksInvalid(t *testing.T) {
	ok := outputFileName("/work/app", bomgen.FormatCycloneDX, true)
	bad := outputFileName("/work/app", bomgen.FormatCycloneDX, false)
	if !strings.HasPrefix(ok, "app-sbom-") || !strings.HasSuffix(ok, ".cdx.json") || strings.Contains(ok, "invalid") {
		t.Errorf("valid name = %s", ok)
	}
	if !strings.HasSuffix(bad, "-invalid.cdx.json") {
		t.Errorf("invalid name = %s", bad)
	}
	if !strings.HasSuffix(outputFileName("/x", bomgen.FormatSPDX, true), ".spdx.json") {
		t.Error("SPDX output must use .spdx.json")
	}
}

func TestRebrandEngineRemovesEngineNames(t *testing.T) {
	in := []byte(`{"bomFormat":"CycloneDX","metadata":{"tools":{"components":[{"name":"@cyclonedx/cdxgen"}]}},"components":[{"name":"cdxgen-helper"}]}`)
	out := string(rebrandEngine(in, bomgen.EngineSbomgen, bomgen.FormatCycloneDX))
	for _, bad := range []string{"cdxgen", "@cyclonedx"} {
		if strings.Contains(out, bad) {
			t.Errorf("engine name %q leaked: %s", bad, out)
		}
	}
}

func TestRebrandEngineSPDXRemovesTrivyIdentity(t *testing.T) {
	in := []byte(`{"documentNamespace":"http://trivy.dev/filesystem//src","creationInfo":{"creators":["Tool: trivy-dev"]},"packages":[{"annotations":[{"annotator":"Tool: trivy-dev"}]}]}`)
	out := string(rebrandEngine(in, bomgen.EngineImgscan, bomgen.FormatSPDX))
	if strings.Contains(strings.ToLower(out), "trivy") {
		t.Errorf("SPDX still carries engine name: %s", out)
	}
	if !strings.Contains(out, "Tool: knoxctl") {
		t.Errorf("annotator not rebranded: %s", out)
	}
}
