// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package ui

import (
	"strings"
	"testing"
)

func TestScrubLogLineUsesAliases(t *testing.T) {
	cases := map[string]string{
		"cdxgen 11.2.0 starting":           "sbomgen 11.2.0 starting",
		"syft: scanning dir":               "pkgscan: scanning dir",
		"Trivy found 3 packages":           "imgscan found 3 packages",
		"cyclonedx-cli not found on PATH":  "validator not found on PATH",
		"CycloneDX CLI validation passed":  "validator validation passed",
		"CycloneDX JSON format is correct": "CycloneDX JSON format is correct",
	}
	for in, want := range cases {
		if got := scrubLogLine(in); got != want {
			t.Errorf("scrubLogLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScrubbedSendRewritesOnlyLogLines(t *testing.T) {
	var got []interface{}
	send := scrubbedSend(func(event string, data interface{}) { got = append(got, data) })
	send("log", map[string]string{"line": "cdxgen started"})
	send("log", map[string]interface{}{"line": "trivy done"})
	send("progress", map[string]interface{}{"message": "syft step"})
	if got[0].(map[string]string)["line"] != "sbomgen started" {
		t.Errorf("string log line not scrubbed: %v", got[0])
	}
	if got[1].(map[string]interface{})["line"] != "imgscan done" {
		t.Errorf("interface log line not scrubbed: %v", got[1])
	}
	if got[2].(map[string]interface{})["message"] != "syft step" {
		t.Errorf("progress message must pass through unchanged: %v", got[2])
	}
	for _, d := range got {
		if strings.Contains(strings.ToLower(strings.Join(flatten(d), " ")), "cdxgen") {
			t.Errorf("upstream name leaked: %v", d)
		}
	}
}

func flatten(d interface{}) []string {
	switch v := d.(type) {
	case map[string]string:
		var out []string
		for _, s := range v {
			out = append(out, s)
		}
		return out
	case map[string]interface{}:
		var out []string
		for _, s := range v {
			if str, ok := s.(string); ok {
				out = append(out, str)
			}
		}
		return out
	}
	return nil
}

func TestEngineEnvPassesGitHubToken(t *testing.T) {
	base := []string{"PATH=/bin"}
	if got := engineEnv("", base); len(got) != 1 {
		t.Errorf("no token must leave the environment unchanged: %v", got)
	}
	got := strings.Join(engineEnv("ghp_test", base), " ")
	if !strings.Contains(got, "GITHUB_TOKEN=ghp_test") || !strings.Contains(got, "GH_TOKEN=ghp_test") {
		t.Errorf("token not passed: %s", got)
	}
}

func TestRateLimitShownOnce(t *testing.T) {
	var got []string
	send := scrubbedSend(func(event string, data interface{}) {
		if event == "log" {
			got = append(got, logLine(data))
		}
	})
	for i := 0; i < 3; i++ {
		send("log", map[string]string{"line": "Rate limit exceeded for REST API of github.com. Please ensure GITHUB_TOKEN is set"})
	}
	if len(got) != 1 || !strings.Contains(got[0], "BOM Settings") {
		t.Errorf("expected one hint, got %v", got)
	}
}

func TestGoListFailuresCollapseToOneWarning(t *testing.T) {
	var got []string
	send := scrubbedSend(func(event string, data interface{}) {
		if event == "log" {
			got = append(got, logLine(data))
		}
	})
	feed := []string{
		"go list -deps command has failed for C:\\Users\\a\\kubearmor\\tests",
		"1. Check if the correct version of golang is installed. Try building the application using go build or make command to troubleshoot.",
		"2. If the application uses private go modules, ensure the environment variable GOPRIVATE is set.",
		"Ensure $HOME/.netrc file contains a valid username and password for the private repos.",
		"3. Alternatively, consider generating a post-build SBOM from the built binary using blint. Use the official container image and invoke cdxgen.",
		"go list -deps command has failed for C:\\Users\\a\\kubearmor\\protobuf",
		"1. Check if the correct version of golang is installed.",
		"Manually parsing go.mod files. The resultant BOM would be incomplete.",
		"[",
		"  'Invalid purl pkg:golang/../'",
		"]",
		"Error: exit status 1",
	}
	for _, l := range feed {
		send("log", map[string]string{"line": l})
	}
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "Go module graph incomplete: the Go toolchain could not list 2 module(s)") {
		t.Errorf("summary warning missing or wrong count:\n%s", joined)
	}
	for _, bad := range []string{"go list -deps", "Ensure", "blint", "cdxgen", "Invalid purl", "Check if"} {
		if strings.Contains(joined, bad) {
			t.Errorf("log still shows %q:\n%s", bad, joined)
		}
	}
	if len(got) != 2 || got[len(got)-1] != "Error: exit status 1" {
		t.Errorf("expected summary then the exit line, got %d lines:\n%s", len(got), joined)
	}
}
