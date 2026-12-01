// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"os"
	"path/filepath"
	"strings"
)

// Project is a folder that holds manifest files: the scanned root itself ("."),
// or one of its top-level folders. A monorepo is a list of projects, each with
// its own main technology.
type Project struct {
	Path   string      // "." for the root, otherwise the top-level folder name
	Stacks []Detection // stacks detected inside the project, in table order
}

// DetectProjects returns the projects under root. Manifests directly in the root
// form the "." project. Each top-level folder with manifests is one project; its
// stacks are detected recursively, so a project's subfolders belong to it.
func DetectProjects(root string) ([]Project, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []Project
	rootDets := map[string]*Detection{}
	var rootOrder []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		for _, s := range stackTable {
			if !matchesStack(s, e.Name()) {
				continue
			}
			d, ok := rootDets[s.ID]
			if !ok {
				d = &Detection{Stack: s}
				rootDets[s.ID] = d
				rootOrder = append(rootOrder, s.ID)
			}
			d.Files = append(d.Files, e.Name())
		}
	}
	if len(rootOrder) > 0 {
		var dets []Detection
		for _, s := range stackTable {
			if d, ok := rootDets[s.ID]; ok {
				dets = append(dets, *d)
			}
		}
		out = append(out, Project{Path: ".", Stacks: dets})
	}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || skipDirs[name] || strings.HasPrefix(name, ".") {
			continue
		}
		dets, err := Detect(filepath.Join(root, name))
		if err != nil || len(dets) == 0 {
			continue
		}
		out = append(out, Project{Path: name, Stacks: dets})
	}
	return out, nil
}

// MainStack returns the stack with the most files in the project, or nil when
// the project has no stacks. Ties go to the first stack in table order.
func (p Project) MainStack() *Detection {
	var best *Detection
	for i := range p.Stacks {
		if best == nil || len(p.Stacks[i].Files) > len(best.Files) {
			best = &p.Stacks[i]
		}
	}
	return best
}
