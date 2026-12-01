// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDetectProjectsGroupsByTopLevelFolder(t *testing.T) {
	root := t.TempDir()
	// One project with many Python files and no npm; a second project with one npm file.
	for _, f := range []string{"api/requirements.txt", "api/jobs/a/requirements.txt", "api/jobs/b/requirements.txt", "api/jobs/c/requirements.txt"} {
		writeFile(t, filepath.Join(root, f))
	}
	writeFile(t, filepath.Join(root, "web/package.json"))
	projects, err := DetectProjects(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(projects) != 2 || projects[0].Path != "api" || projects[1].Path != "web" {
		t.Fatalf("projects = %+v", projects)
	}
	if main := projects[0].MainStack(); main == nil || main.Stack.ID != "python" {
		t.Errorf("api main stack = %+v", main)
	}
	if main := projects[1].MainStack(); main == nil || main.Stack.ID != "npm" {
		t.Errorf("web main stack = %+v", main)
	}
}

func TestDetectProjectsRootProject(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"))
	projects, err := DetectProjects(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(projects) != 1 || projects[0].Path != "." {
		t.Fatalf("projects = %+v", projects)
	}
}
