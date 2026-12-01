// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stackOf(t *testing.T, id string) Stack {
	t.Helper()
	s, ok := StackByID(id)
	if !ok {
		t.Fatalf("stack %s missing", id)
	}
	return s
}

func TestEngineArgsSbomgenCycloneDXOnly(t *testing.T) {
	s := stackOf(t, "npm")
	args, err := EngineArgs(EngineSbomgen, s, "/src", FormatCycloneDX, "/out.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	if !strings.HasPrefix(got, "sbomgen -t js --spec-version 1.6 --no-install-deps --profile license-compliance -o /out.json") {
		t.Errorf("unexpected sbomgen args: %s", got)
	}
	if _, err := EngineArgs(EngineSbomgen, s, "/src", FormatSPDX, "/out.json", nil); err == nil {
		t.Error("sbomgen must refuse SPDX output")
	}
}

func TestEngineArgsPkgscanAndImgscan(t *testing.T) {
	rust := stackOf(t, "rust")
	args, err := EngineArgs(EnginePkgscan, rust, "/src/app", FormatSPDX, "/o.json", []string{"target"})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	for _, want := range []string{"pkgscan scan dir:/src/app", "spdx-json=/o.json", "--source-name app", "--exclude target"} {
		if !strings.Contains(got, want) {
			t.Errorf("pkgscan args %q missing %q", got, want)
		}
	}

	args, err = EngineArgs(EngineImgscan, stackOf(t, "container"), "/src", FormatCycloneDX, "/o.json", []string{"build"})
	if err != nil {
		t.Fatal(err)
	}
	got = strings.Join(args, " ")
	if !strings.Contains(got, "imgscan fs --scanners license --list-all-pkgs --format cyclonedx") ||
		!strings.Contains(got, "--skip-dirs build") {
		t.Errorf("imgscan args = %s", got)
	}
	// Vulnerability and secret scanners must never be enabled in SBOM mode.
	if strings.Contains(got, "vuln") || strings.Contains(got, "secret") {
		t.Errorf("imgscan args enable vulnerability or secret scanning: %s", got)
	}
}

func TestEngineOrderStartsWithStackDefault(t *testing.T) {
	order := EngineOrder(stackOf(t, "rust"))
	want := []string{EnginePkgscan, EngineSbomgen, EngineImgscan}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order = %v, want %v", order, want)
		}
	}
}

func TestCheckPrereqFileAndBin(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "packages.lock.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := CheckPrereq(Prereq{Check: "file:packages.lock.json"}, root)
	if !st.Met {
		t.Errorf("existing lock file not met: %+v", st)
	}
	st = CheckPrereq(Prereq{Check: "file:missing.lock"}, root)
	if st.Met {
		t.Error("missing lock file reported as met")
	}
	st = CheckPrereq(Prereq{Check: "bin:definitely-not-a-real-binary-xyz"}, root)
	if st.Met {
		t.Error("missing binary reported as met")
	}
	st = CheckPrereq(Prereq{}, root)
	if st.Met {
		t.Error("empty check must not be met")
	}
}

func TestEngineArgsInstallDepsSwitch(t *testing.T) {
	s, ok := StackByID("npm")
	if !ok {
		t.Fatal("js stack missing")
	}
	off, err := EngineArgsOpts(EngineSbomgen, s, "/src", "cyclonedx-json", "/out.json", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	on, err := EngineArgsOpts(EngineSbomgen, s, "/src", "cyclonedx-json", "/out.json", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	joined := func(a []string) string { return strings.Join(a, " ") }
	if !strings.Contains(joined(off), "--no-install-deps") || strings.Contains(joined(off), "--install-deps ") {
		t.Errorf("default must not install: %s", joined(off))
	}
	if !strings.Contains(joined(on), " --install-deps ") || strings.Contains(joined(on), "--no-install-deps") {
		t.Errorf("install option must pass --install-deps: %s", joined(on))
	}
}
