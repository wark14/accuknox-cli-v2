// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Engine names as they are exposed to users. The mapping to the underlying
// scanner binaries is internal and must not be shown in the UI or the BOM.
const (
	EngineSbomgen = "sbomgen" // primary CycloneDX generator
	EngineImgscan = "imgscan" // filesystem / rootfs scanner
	EnginePkgscan = "pkgscan" // package scanner
)

// HashSource describes where a verifiable package hash can come from.
type HashSource struct {
	// File is the lock file that stores the hash, empty if none exists.
	File string `json:"file"`
	// Algorithm is the digest the lock file stores (for example "SHA-512").
	Algorithm string `json:"algorithm"`
	// Verified is true when the hash has been checked against the registry
	// artifact during testing.
	Verified bool `json:"verified"`
	// Note explains the gap when no verifiable hash is available.
	Note string `json:"note"`
	// Check says how a reader validates a component hash against the lock file.
	Check string `json:"check"`
}

// Stack describes one technology stack: how to recognise it, which files the
// scan reads, the default engine, what it needs on the host, and where hashes
// come from. The UI renders its requirements panel from this table.
type Stack struct {
	ID         string   // stable identifier, for example "npm"
	Label      string   // display name, for example "npm / Angular"
	Markers    []string // file-name globs ("*.csproj"), exact names ("go.mod") or suffixes (".rockspec")
	Lockfiles  []string // lock files the scan should read
	Engine     string   // default engine (EngineSbomgen, EngineImgscan, EnginePkgscan)
	CDXType    string   // project type for the CycloneDX generator (for example "js")
	Prereqs    []Prereq // host requirements and the check for each
	HashSource HashSource
}

// Prereq is a host or project requirement the UI shows with a status check.
type Prereq struct {
	Name     string // human-readable requirement
	Required bool   // false means recommended, not required
	// Command is the fix shown to the user when the requirement is missing.
	// The app never runs it.
	Command string
	// Missing says what the scan loses when this requirement is not met.
	Missing string
	// Check tells the status check what to test: "file:<name>" looks for a
	// file in the scanned folder, "bin:<name>" looks for a program on PATH.
	Check string
}

// stackTable is the single source of truth for stack requirements. Adding a
// stack means adding an entry here, not changing UI code.
var stackTable = []Stack{
	{
		ID: "npm", Label: "JavaScript / TypeScript (npm)",
		Markers:   []string{"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "deno.lock", "bower.json", "angular.json"},
		Lockfiles: []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"},
		Engine:    EngineSbomgen,
		CDXType:   "js",
		Prereqs: []Prereq{
			{Name: "Lock file (hashes and the full dependency tree come from it)", Required: true,
				Command: "npm install --package-lock-only --ignore-scripts", Check: "file:package-lock.json",
				Missing: "No hashes are kept, and the dependency tree may be incomplete."},
			{Name: "node_modules (fuller licence data)", Required: false,
				Command: "npm ci", Check: "dir:node_modules",
				Missing: "Licence data is limited to what the lock file records."},
			{Name: "Node.js and npm (for install dependencies)", Required: false,
				Command: "Install Node.js, which includes npm", Check: "bin:npm",
				Missing: "The install dependencies option cannot run; the scan uses the lock file only."},
		},
		HashSource: HashSource{File: "package-lock.json", Algorithm: "SHA-512", Verified: true,
			Check: `Find name and version in package-lock.json. Compare its "integrity" SHA-512 (as hex) with this hash.`},
	},
	{
		ID: "dotnet", Label: ".NET",
		Markers:   []string{"*.sln", "*.slnx", "*.csproj", "*.vbproj", "*.fsproj", "packages.lock.json", "packages.config", "packages.props", "Directory.Packages.props", "*.deps.json"},
		Lockfiles: []string{"packages.lock.json"},
		Engine:    EngineSbomgen,
		CDXType:   "dotnet",
		Prereqs: []Prereq{
			{Name: "Lock file (hashes come from it)", Required: true,
				Command: "Set <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile> and run dotnet restore", Check: "file:packages.lock.json",
				Missing: "No hashes are kept, and packages are read from project files only."},
			{Name: ".NET SDK (for install dependencies)", Required: false,
				Command: "Install the .NET SDK", Check: "bin:dotnet",
				Missing: "The install dependencies option cannot run; transitive packages may be missing."},
		},
		HashSource: HashSource{File: "packages.lock.json", Algorithm: "SHA-512", Verified: true,
			Check: `Find the package in packages.lock.json. Compare its "contentHash" (SHA-512, as hex) with this hash.`},
	},
	{
		ID: "python", Label: "Python",
		Markers:   []string{"requirements.txt", "*requirements*.txt", "pyproject.toml", "setup.py", "Pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "pylock.*.toml"},
		Lockfiles: []string{"uv.lock", "poetry.lock", "Pipfile.lock"},
		Engine:    EngineSbomgen,
		CDXType:   "python",
		Prereqs: []Prereq{
			{Name: "Lock file that stores hashes (uv.lock, poetry.lock or Pipfile.lock)", Required: true,
				Command: "uv lock   (or poetry lock, or pipenv lock)", Check: "any:uv.lock|poetry.lock|Pipfile.lock",
				Missing: "No hashes are kept, and versions come from requirements files that may not pin them."},
			{Name: "Python (for install dependencies)", Required: false,
				Command: "Install Python, then pip install -r requirements.txt", Check: "bin:python",
				Missing: "The install dependencies option cannot run; packages installed on this machine are not read."},
		},
		HashSource: HashSource{
			File: "uv.lock", Algorithm: "SHA-256", Verified: false,
			Check: `Find the package in uv.lock. Compare the sha256 of its wheel or sdist with this hash.`,
		},
	},
	{
		ID: "go", Label: "Go",
		Markers:   []string{"go.mod", "go.sum", "Gopkg.lock"},
		Lockfiles: []string{"go.sum"},
		Engine:    EngineSbomgen,
		CDXType:   "go",
		Prereqs: []Prereq{
			{Name: "Go toolchain (full dependency graph)", Required: true,
				Command: "Install the Go version named in go.mod, then rescan", Check: "bin:go",
				Missing: "The dependency graph is read from go.mod by hand, so the BOM may be incomplete and may list paths as modules."},
		},
		HashSource: HashSource{
			File: "go.sum", Note: "go.sum stores h1 (dirhash) values, not file SHA-256. The engine's SHA-256 values could not be matched to the module zip or .mod file.",
			Check: "Go hashes cannot be validated here, so they are not kept in the output.",
		},
	},
	{
		ID: "java", Label: "Java (Maven / Gradle)",
		Markers:   []string{"pom.xml", "*pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "gradle.lockfile", "gradle.lockfile*", "build.sbt", "build.sbt.lock", "verification-metadata.xml"},
		Lockfiles: []string{"gradle.lockfile", "pom.xml"},
		Engine:    EngineSbomgen,
		CDXType:   "java",
		Prereqs: []Prereq{
			{Name: "Maven (dependency resolution)", Required: false,
				Command: "Install Maven", Check: "bin:mvn",
				Missing: "Dependencies are read from pom.xml only; transitive dependencies may be missing."},
			{Name: "Gradle (dependency resolution)", Required: false,
				Command: "Install Gradle, or use the Gradle wrapper", Check: "bin:gradle",
				Missing: "Dependencies are read from the Gradle files only; transitive dependencies may be missing."},
		},
		HashSource: HashSource{
			Note: "Maven and Gradle files store no hashes. Maven publishes .sha1 files per artifact, which needs a registry lookup.",
		},
	},
	{
		ID: "rust", Label: "Rust",
		Markers:   []string{"Cargo.toml", "Cargo.lock"},
		Lockfiles: []string{"Cargo.lock"},
		Engine:    EnginePkgscan,
		Prereqs: []Prereq{
			{Name: "Lock file (hashes and the full dependency tree come from it)", Required: true,
				Command: "cargo generate-lockfile", Check: "file:Cargo.lock",
				Missing: "No hashes are kept, and dependencies are read from Cargo.toml only."},
		},
		HashSource: HashSource{File: "Cargo.lock", Algorithm: "SHA-256", Verified: true,
			Check: `Find the package in Cargo.lock. Compare its "checksum" (SHA-256) with this hash.`},
	},
	{
		ID: "php", Label: "PHP",
		Markers:   []string{"composer.json", "composer.lock"},
		Lockfiles: []string{"composer.lock"},
		Engine:    EngineSbomgen,
		CDXType:   "php",
		Prereqs: []Prereq{
			{Name: "Lock file", Required: true,
				Command: "composer update --lock", Check: "file:composer.lock",
				Missing: "No hashes are kept, and the dependency tree may be incomplete."},
			{Name: "Composer (for install dependencies)", Required: false,
				Command: "Install Composer, then composer install", Check: "bin:composer",
				Missing: "The install dependencies option cannot run; installed packages are not read."},
		},
		HashSource: HashSource{
			File: "composer.lock",
			Note: "Packagist's dist.shasum was empty for the tested package, so no hash is available.",
		},
	},
	{
		ID: "ruby", Label: "Ruby",
		Markers:   []string{"Gemfile", "Gemfile.lock", "Gemfile.next.lock", "*.gemspec"},
		Lockfiles: []string{"Gemfile.lock"},
		Engine:    EngineSbomgen,
		CDXType:   "ruby",
		Prereqs: []Prereq{
			{Name: "Lock file", Required: true,
				Command: "bundle lock", Check: "file:Gemfile.lock",
				Missing: "No hashes are kept, and gems are read from the Gemfile only."},
			{Name: "Bundler (for install dependencies)", Required: false,
				Command: "gem install bundler, then bundle install", Check: "bin:bundle",
				Missing: "The install dependencies option cannot run; installed gems are not read."},
		},
		HashSource: HashSource{
			File: "Gemfile.lock",
			Note: "Gemfile.lock stores no checksums.",
		},
	},
	{
		ID: "dart", Label: "Dart / Flutter",
		Markers:   []string{"pubspec.yaml", "pubspec.yml", "pubspec.lock"},
		Lockfiles: []string{"pubspec.lock"},
		Engine:    EnginePkgscan,
		Prereqs: []Prereq{
			{Name: "Lock file", Required: true,
				Command: "dart pub get", Check: "file:pubspec.lock",
				Missing: "Packages are read from pubspec.yaml; transitive versions may be missing."},
			{Name: "Dart SDK (for install dependencies)", Required: false,
				Command: "Install the Dart SDK", Check: "bin:dart",
				Missing: "The install dependencies option cannot run."},
		},
		HashSource: HashSource{Note: "Hashes are not available for this stack."},
	},
	{
		ID: "c", Label: "C / C++",
		Markers:   []string{"CMakeLists.txt", "*.cmake", "conanfile.txt", "conanfile.py", "conan.lock", "collider.lock"},
		Lockfiles: []string{"conan.lock"},
		Engine:    EngineSbomgen,
		CDXType:   "c",
		Prereqs: []Prereq{
			{Name: "Lock file (conan.lock)", Required: true,
				Command: "conan lock create .", Check: "any:conan.lock|conanfile.txt|conanfile.py",
				Missing: "Only directly declared packages are listed, and none has a verified hash."},
		},
		HashSource: HashSource{
			Note: "C/C++ projects without a package-manager lock file have no verifiable hashes.",
		},
	},
	{
		ID: "container", Label: "Container / rootfs",
		Markers:   []string{"Dockerfile", "*Dockerfile*", "Containerfile", "*Containerfile*"},
		Lockfiles: nil,
		Engine:    EngineImgscan,
		Prereqs: []Prereq{
			{Name: "Container image or rootfs to scan (a Dockerfile lists no packages)", Required: true,
				Command: "Build the image, then scan it: docker build -t <name> .", Check: "any:Dockerfile|Containerfile",
				Missing: "Only the Dockerfile is read; the packages inside the image are not listed."},
		},
		HashSource: HashSource{
			Note: "Hashes are not available for this stack.",
		},
	},
}

// skipDirs are never descended into during detection.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "target": true,
	".venv": true, "venv": true, "__pycache__": true, "testdata": true,
}

// Stacks returns a copy of the stack table, in display order.
func Stacks() []Stack {
	out := make([]Stack, len(stackTable))
	copy(out, stackTable)
	return out
}

// StackByID returns the stack with the given ID.
func StackByID(id string) (Stack, bool) {
	for _, s := range stackTable {
		if s.ID == id {
			return s, true
		}
	}
	return Stack{}, false
}

// Detection is the result of inspecting one stack under a source root.
type Detection struct {
	Stack    Stack
	Files    []string // manifest and lock files found, relative to the root
	Lockfile bool     // true when at least one of the stack's lock files exists
}

// Detect walks root and reports which stacks have manifest or lock files in
// it. Results follow the stack table order. Files are relative to root and
// sorted. A stack with no matching files is omitted.
func Detect(root string) ([]Detection, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fs.ErrInvalid
	}
	found := map[string][]string{} // stack ID -> files
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		name := d.Name()
		for _, s := range stackTable {
			if matchesStack(s, name) {
				found[s.ID] = append(found[s.ID], filepath.ToSlash(rel))
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	var out []Detection
	for _, s := range stackTable {
		files, ok := found[s.ID]
		if !ok {
			continue
		}
		sort.Strings(files)
		det := Detection{Stack: s, Files: files}
		for _, f := range files {
			for _, lf := range s.Lockfiles {
				if filepath.Base(f) == lf {
					det.Lockfile = true
				}
			}
		}
		out = append(out, det)
	}
	return out, nil
}

// matchesStack reports whether a file name identifies the stack. Markers that
// start with "." are suffixes; all others must match the name exactly.
// Lock files count as matches too, so a lock-only folder is still detected.
func matchesStack(s Stack, name string) bool {
	for _, m := range s.Markers {
		if markerMatches(m, name) {
			return true
		}
	}
	for _, lf := range s.Lockfiles {
		if name == lf {
			return true
		}
	}
	return false
}

// markerMatches reports whether a file name matches one marker. A marker is a
// file-name glob ("*.csproj", "requirements*.txt"), an exact name ("go.mod"), or
// a suffix when it starts with "." and has no glob characters (".rockspec").
func markerMatches(marker, name string) bool {
	if strings.HasPrefix(marker, ".") && !strings.ContainsAny(marker, "*?[") {
		return strings.HasSuffix(name, marker)
	}
	ok, err := path.Match(marker, name)
	return err == nil && ok
}
