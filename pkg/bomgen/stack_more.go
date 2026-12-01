// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

// moreStacks extends the stack table with the remaining package ecosystems that
// the generator, the package scanner or the image scanner read. The generator
// project type comes from its project-types document; markers and lock files
// come from the same document. Infrastructure, AI-tool, mobile-app and OS
// artifact types are not package ecosystems and are not listed here.
var moreStacks = []Stack{
	{
		ID: "swift", Label: "Swift / CocoaPods",
		Markers:   []string{"Package.swift", "Package.resolved", ".package.resolved", "Podfile", "Podfile.lock"},
		Lockfiles: []string{"Package.resolved", "Podfile.lock"},
		Engine:    EngineSbomgen, CDXType: "swift",
		Prereqs: []Prereq{
			{Name: "Lock file (Package.resolved or Podfile.lock)", Required: true,
				Command: "swift package resolve   (or pod install)", Check: "any:Package.resolved|Podfile.lock",
				Missing: "Dependencies are read from the manifest only; versions may be unpinned."},
			{Name: "Swift toolchain (for install dependencies)", Required: false,
				Command: "Install Xcode or the Swift toolchain", Check: "bin:swift",
				Missing: "The install dependencies option cannot run."},
		},
		HashSource: HashSource{Note: "Swift and CocoaPods lock files store no verifiable hashes."},
	},
	{
		ID: "elixir", Label: "Elixir",
		Markers:   []string{"mix.exs", "mix.lock"},
		Lockfiles: []string{"mix.lock"},
		Engine:    EngineSbomgen, CDXType: "elixir",
		Prereqs: []Prereq{
			{Name: "Lock file (mix.lock)", Required: true,
				Command: "mix deps.get", Check: "file:mix.lock",
				Missing: "Versions are read from mix.exs only; transitive dependencies may be missing."},
			{Name: "Elixir and Mix (for install dependencies)", Required: false,
				Command: "Install Elixir, which includes Mix", Check: "bin:mix",
				Missing: "The install dependencies option cannot run."},
		},
		HashSource: HashSource{Note: "mix.lock stores a checksum per package, which is not read here."},
	},
	{
		ID: "erlang", Label: "Erlang (rebar3)",
		Markers:   []string{"rebar.config", "rebar.lock"},
		Lockfiles: []string{"rebar.lock"},
		Engine:    EngineSbomgen, CDXType: "erlang",
		Prereqs: []Prereq{
			{Name: "Lock file (rebar.lock)", Required: true,
				Command: "rebar3 lock", Check: "file:rebar.lock",
				Missing: "Versions are read from rebar.config only; transitive dependencies may be missing."},
			{Name: "rebar3 (for install dependencies)", Required: false,
				Command: "Install rebar3", Check: "bin:rebar3",
				Missing: "The install dependencies option cannot run."},
		},
		HashSource: HashSource{Note: "rebar.lock stores no verifiable hashes."},
	},
	{
		ID: "haskell", Label: "Haskell",
		Markers:   []string{"*.cabal", "cabal.project", "cabal.project.freeze", "stack.yaml", "stack.yaml.lock"},
		Lockfiles: []string{"cabal.project.freeze", "stack.yaml.lock"},
		Engine:    EngineSbomgen, CDXType: "haskell",
		Prereqs: []Prereq{
			{Name: "Lock file (cabal.project.freeze or stack.yaml.lock)", Required: true,
				Command: "cabal freeze   (or stack build)", Check: "any:cabal.project.freeze|stack.yaml.lock",
				Missing: "Versions come from the .cabal file ranges; transitive dependencies may be missing."},
			{Name: "Cabal or Stack (for install dependencies)", Required: false,
				Command: "Install Cabal or Stack", Check: "bin:cabal",
				Missing: "The install dependencies option cannot run."},
		},
		HashSource: HashSource{Note: "Haskell lock files store no verifiable hashes."},
	},
	{
		ID: "lua", Label: "Lua (LuaRocks)",
		Markers:   []string{"*.rockspec", "luarocks.lock"},
		Lockfiles: []string{"luarocks.lock"},
		Engine:    EngineSbomgen, CDXType: "lua",
		Prereqs: []Prereq{
			{Name: "Lock file (luarocks.lock)", Required: true,
				Command: "luarocks build   (creates luarocks.lock)", Check: "file:luarocks.lock",
				Missing: "Versions are read from the rockspec only; transitive dependencies may be missing."},
			{Name: "LuaRocks (for install dependencies)", Required: false,
				Command: "Install LuaRocks", Check: "bin:luarocks",
				Missing: "The install dependencies option cannot run."},
		},
		HashSource: HashSource{Note: "LuaRocks lock files store no verifiable hashes."},
	},
	{
		ID: "nix", Label: "Nix (flakes)",
		Markers:   []string{"flake.nix", "flake.lock"},
		Lockfiles: []string{"flake.lock"},
		Engine:    EngineSbomgen, CDXType: "nix",
		Prereqs: []Prereq{
			{Name: "Lock file (flake.lock)", Required: true,
				Command: "nix flake lock", Check: "file:flake.lock",
				Missing: "Inputs are not pinned, so the list may change between scans."},
			{Name: "Nix (for install dependencies)", Required: false,
				Command: "Install Nix", Check: "bin:nix",
				Missing: "The install dependencies option cannot run."},
		},
		HashSource: HashSource{Note: "flake.lock stores narHash per input, which is not read here."},
	},
	{
		ID: "ocaml", Label: "OCaml (opam, dune)",
		Markers:   []string{"*.opam", "*opam", "dune-project", "*.opam.locked"},
		Lockfiles: []string{"opam.locked"},
		Engine:    EngineSbomgen, CDXType: "ocaml",
		Prereqs: []Prereq{
			{Name: "Opam lock files (*.opam.locked)", Required: false,
				Command: "opam lock", Check: "file:dune-project",
				Missing: "Dependencies are read from the .opam files only; versions may be unpinned."},
			{Name: "opam (for install dependencies)", Required: false,
				Command: "Install opam", Check: "bin:opam",
				Missing: "The install dependencies option cannot run."},
		},
		HashSource: HashSource{Note: "OCaml lock files store no verifiable hashes here."},
	},
	{
		ID: "r", Label: "R (renv)",
		Markers:   []string{"renv.lock"},
		Lockfiles: []string{"renv.lock"},
		Engine:    EngineSbomgen, CDXType: "r",
		Prereqs: []Prereq{
			{Name: "Lock file (renv.lock)", Required: true,
				Command: "renv::snapshot()", Check: "file:renv.lock",
				Missing: "Packages are not pinned; the list may change between scans."},
			{Name: "R (for install dependencies)", Required: false,
				Command: "Install R", Check: "bin:Rscript",
				Missing: "The install dependencies option cannot run."},
		},
		HashSource: HashSource{Note: "renv.lock stores no verifiable hashes."},
	},
	{
		ID: "julia", Label: "Julia",
		Markers:   []string{"Project.toml", "Manifest.toml"},
		Lockfiles: []string{"Manifest.toml"},
		Engine:    EngineSbomgen, CDXType: "julia",
		Prereqs: []Prereq{
			{Name: "Lock file (Manifest.toml)", Required: true,
				Command: "julia --project -e 'using Pkg; Pkg.instantiate()'", Check: "file:Manifest.toml",
				Missing: "Versions are read from Project.toml only; transitive dependencies may be missing."},
			{Name: "Julia (for install dependencies)", Required: false,
				Command: "Install Julia", Check: "bin:julia",
				Missing: "The install dependencies option cannot run."},
		},
		HashSource: HashSource{Note: "Manifest.toml stores git-tree hashes, which are not read here."},
	},
	{
		ID: "clojure", Label: "Clojure",
		Markers:   []string{"deps.edn", "project.clj"},
		Lockfiles: nil,
		Engine:    EngineSbomgen, CDXType: "clojure",
		Prereqs: []Prereq{
			{Name: "Dependency file (deps.edn or project.clj)", Required: true,
				Command: "clojure -P   (or lein deps)", Check: "any:deps.edn|project.clj",
				Missing: "There is no lock file; versions may float and transitive dependencies may be missing."},
		},
		HashSource: HashSource{Note: "Clojure projects here have no lock file with hashes."},
	},
	{
		ID: "zig", Label: "Zig",
		Markers:   []string{"build.zig.zon"},
		Lockfiles: nil,
		Engine:    EngineSbomgen, CDXType: "zig",
		Prereqs: []Prereq{
			{Name: "Zig toolchain (for install dependencies)", Required: false,
				Command: "zig fetch --save <url>", Check: "bin:zig",
				Missing: "The install dependencies option cannot run; dependencies are read from build.zig.zon only."},
		},
		HashSource: HashSource{Note: "build.zig.zon stores its own hashes, which are not read here."},
	},
	{
		ID: "gleam", Label: "Gleam",
		Markers:   []string{"gleam.toml", "manifest.toml"},
		Lockfiles: []string{"manifest.toml"},
		Engine:    EngineSbomgen, CDXType: "gleam",
		Prereqs: []Prereq{
			{Name: "Lock file (manifest.toml)", Required: true,
				Command: "gleam deps download", Check: "file:manifest.toml",
				Missing: "Versions are read from gleam.toml only; transitive dependencies may be missing."},
		},
		HashSource: HashSource{Note: "manifest.toml hashes are not read here."},
	},
	{
		ID: "mojo", Label: "Mojo",
		Markers:   []string{"mojoproject.toml", "pixi.lock"},
		Lockfiles: []string{"pixi.lock"},
		Engine:    EngineSbomgen, CDXType: "mojo",
		Prereqs: []Prereq{
			{Name: "Lock file (pixi.lock)", Required: true,
				Command: "pixi lock", Check: "file:pixi.lock",
				Missing: "Versions are read from mojoproject.toml only; the list may change between scans."},
		},
		HashSource: HashSource{Note: "pixi.lock hashes are not read here."},
	},
	{
		ID: "crystal", Label: "Crystal",
		Markers:   []string{"shard.yml", "shard.lock"},
		Lockfiles: []string{"shard.lock"},
		Engine:    EngineSbomgen, CDXType: "crystal",
		Prereqs: []Prereq{
			{Name: "Lock file (shard.lock)", Required: true,
				Command: "shards install", Check: "file:shard.lock",
				Missing: "Versions are read from shard.yml only; transitive dependencies may be missing."},
		},
		HashSource: HashSource{Note: "shard.lock stores no verifiable hashes."},
	},
	{
		ID: "nim", Label: "Nim (nimble)",
		Markers:   []string{"*.nimble", "nimble.lock"},
		Lockfiles: []string{"nimble.lock"},
		Engine:    EngineSbomgen, CDXType: "nim",
		Prereqs: []Prereq{
			{Name: "Lock file (nimble.lock)", Required: true,
				Command: "nimble lock", Check: "file:nimble.lock",
				Missing: "Versions are read from the .nimble file only; transitive dependencies may be missing."},
		},
		HashSource: HashSource{Note: "nimble.lock hashes are not read here."},
	},
	{
		ID: "perl", Label: "Perl (CPAN, Carton)",
		Markers:   []string{"cpanfile", "cpanfile.snapshot"},
		Lockfiles: []string{"cpanfile.snapshot"},
		Engine:    EngineSbomgen, CDXType: "perl",
		Prereqs: []Prereq{
			{Name: "Lock file (cpanfile.snapshot)", Required: true,
				Command: "carton install", Check: "file:cpanfile.snapshot",
				Missing: "Versions are read from cpanfile only; transitive dependencies may be missing."},
			{Name: "Carton (for install dependencies)", Required: false,
				Command: "cpanm Carton", Check: "bin:carton",
				Missing: "The install dependencies option cannot run."},
		},
		HashSource: HashSource{Note: "cpanfile.snapshot stores no verifiable hashes."},
	},
	{
		ID: "elm", Label: "Elm",
		Markers:   []string{"elm.json"},
		Lockfiles: nil,
		Engine:    EngineSbomgen, CDXType: "elm",
		Prereqs: []Prereq{
			{Name: "Elm toolchain (for install dependencies)", Required: false,
				Command: "npm install -g elm", Check: "bin:elm",
				Missing: "The install dependencies option cannot run; the exact versions are read from elm.json."},
		},
		HashSource: HashSource{Note: "elm.json stores no hashes; exact versions are read from elm-stuff."},
	},
	{
		ID: "spack", Label: "Spack",
		Markers:   []string{"spack.lock"},
		Lockfiles: []string{"spack.lock"},
		Engine:    EngineSbomgen, CDXType: "spack",
		Prereqs: []Prereq{
			{Name: "Lock file (spack.lock)", Required: true,
				Command: "spack concretize", Check: "file:spack.lock",
				Missing: "No lock file means the package list is not pinned."},
		},
		HashSource: HashSource{Note: "spack.lock hashes are not read here."},
	},
	{
		ID: "conda", Label: "Conda environment",
		Markers:   []string{"environment.yml", "environment.yaml"},
		Lockfiles: nil,
		Engine:    EngineImgscan,
		Prereqs: []Prereq{
			{Name: "Environment file (environment.yml)", Required: true,
				Command: "conda env export > environment.yml", Check: "any:environment.yml|environment.yaml",
				Missing: "No environment file means the conda packages cannot be listed."},
		},
		HashSource: HashSource{Note: "Conda environment files store no verifiable hashes here."},
	},
}

func init() {
	stackTable = append(stackTable, moreStacks...)
}
