// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Output formats supported by the automatic SBOM path.
const (
	FormatCycloneDX = "cyclonedx-json"
	FormatSPDX      = "spdx-json"
)

// Provenance labels attached to merged components. The mapping from label to
// engine is internal and must not be shown to users.
const (
	LabelPrimary   = "primary"
	LabelSecondary = "secondary"
	LabelTertiary  = "tertiary"
)

// LabelEngines pairs each provenance label with the engine that produced it,
// in conflict-resolution order.
var LabelEngines = []struct {
	Label  string
	Engine string
}{
	{LabelPrimary, EngineSbomgen},
	{LabelSecondary, EngineImgscan},
	{LabelTertiary, EnginePkgscan},
}

// EngineOrder returns the engines to try for a stack, primary first, with the
// stack's default engine always first. The fallback order is sbomgen,
// imgscan, pkgscan.
func EngineOrder(s Stack) []string {
	order := []string{s.Engine}
	for _, e := range []string{EngineSbomgen, EngineImgscan, EnginePkgscan} {
		if e != s.Engine {
			order = append(order, e)
		}
	}
	return order
}

// EngineSupportsFormat reports whether an engine can produce the format.
// sbomgen emits CycloneDX only.
func EngineSupportsFormat(engine, format string) bool {
	switch engine {
	case EngineSbomgen:
		return format == FormatCycloneDX
	case EngineImgscan, EnginePkgscan:
		return format == FormatCycloneDX || format == FormatSPDX
	}
	return false
}

// EngineArgs returns the knoxctl subcommand arguments that run engine against
// root and write the result to outFile. It returns an error when the engine
// cannot produce the format or the stack has no CycloneDX type for sbomgen.
func EngineArgs(engine string, s Stack, root, format, outFile string, excludes []string) ([]string, error) {
	return EngineArgsOpts(engine, s, root, format, outFile, excludes, false)
}

// EngineArgsOpts is EngineArgs with the dependency-install choice. installDeps lets the
// generator run the project's package manager before it reads the dependency graph.
func EngineArgsOpts(engine string, s Stack, root, format, outFile string, excludes []string, installDeps bool) ([]string, error) {
	if !EngineSupportsFormat(engine, format) {
		return nil, fmt.Errorf("engine %s does not produce %s", engine, format)
	}
	switch engine {
	case EngineSbomgen:
		if s.CDXType == "" {
			return nil, fmt.Errorf("no generator type for stack %s", s.ID)
		}
		// The license-compliance profile makes the generator resolve licences
		// (Go, C#, Python) that the default profile leaves empty. Hashes are unchanged.
		deps := "--no-install-deps"
		if installDeps {
			deps = "--install-deps"
		}
		args := []string{EngineSbomgen, "-t", s.CDXType, "--spec-version", "1.6",
			deps, "--profile", "license-compliance"}
		for _, e := range excludes {
			args = append(args, "--exclude", e)
		}
		return append(args, "-o", outFile, root), nil

	case EngineImgscan:
		f := "cyclonedx"
		if format == FormatSPDX {
			f = "spdx-json"
		}
		args := []string{EngineImgscan, "fs", "--scanners", "license", "--list-all-pkgs",
			"--format", f, "--output", outFile}
		for _, e := range excludes {
			args = append(args, "--skip-dirs", e)
		}
		return append(args, root), nil

	case EnginePkgscan:
		target := "cyclonedx-json"
		if format == FormatSPDX {
			target = "spdx-json"
		}
		args := []string{EnginePkgscan, "scan", "dir:" + root, "-o", target + "=" + outFile,
			"--source-name", filepath.Base(filepath.Clean(root))}
		for _, e := range excludes {
			args = append(args, "--exclude", e)
		}
		return args, nil
	}
	return nil, fmt.Errorf("unknown engine %q", engine)
}

// PrereqStatus is the result of checking one prerequisite on this host or in
// the scanned folder.
type PrereqStatus struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	Command  string `json:"command"`
	Check    string `json:"check"`
	Met      bool   `json:"met"`
	Detail   string `json:"detail"`
	Missing  string `json:"missing"`
}

// CheckPrereq evaluates a prerequisite against root. Unknown check strings are
// reported as not met so they show up in the UI instead of passing silently.
func CheckPrereq(p Prereq, root string) PrereqStatus {
	st := PrereqStatus{Name: p.Name, Required: p.Required, Command: p.Command, Check: p.Check, Missing: p.Missing}
	switch {
	case len(p.Check) > 5 && p.Check[:5] == "file:":
		name := p.Check[5:]
		if _, err := os.Stat(filepath.Join(root, name)); err == nil {
			st.Met, st.Detail = true, name+" found"
		} else {
			st.Detail = name + " not found"
		}
	case len(p.Check) > 4 && p.Check[:4] == "dir:":
		name := p.Check[4:]
		if info, err := os.Stat(filepath.Join(root, name)); err == nil && info.IsDir() {
			st.Met, st.Detail = true, name+" present"
		} else {
			st.Detail = name + " not present"
		}
	case len(p.Check) > 4 && p.Check[:4] == "any:":
		// Met when any of the listed files exists ("any:a.lock|b.lock").
		var found []string
		for _, name := range strings.Split(p.Check[4:], "|") {
			if _, err := os.Stat(filepath.Join(root, name)); err == nil {
				found = append(found, name)
			}
		}
		if len(found) > 0 {
			st.Met, st.Detail = true, strings.Join(found, ", ")+" found"
		} else {
			st.Detail = "none of " + strings.ReplaceAll(p.Check[4:], "|", ", ") + " found"
		}
	case len(p.Check) > 4 && p.Check[:4] == "bin:":
		name := p.Check[4:]
		if path, err := exec.LookPath(name); err == nil {
			st.Met, st.Detail = true, path
		} else {
			st.Detail = name + " not on PATH"
		}
	default:
		st.Detail = "no check defined"
	}
	return st
}
