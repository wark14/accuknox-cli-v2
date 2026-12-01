# Detection markers

A folder is detected as a technology when it contains a file matching one of
its markers. The markers below are the manifest, lock and configuration files
that the three scanners read:

- **Generator (cdxgen):** the project-types document, which lists the files per language.
- **Package scanner (syft):** the file globs its catalogers declare (`WithParserByGlobs`).
- **Image scanner (trivy):** the files its language analyzers require.

Markers are file-name globs (`*.csproj`), exact names (`go.mod`), or suffixes
(`.rockspec`). Detection matches file names only, and skips hidden folders and
the usual dependency folders (node_modules, vendor, and so on).

## Markers by technology

| Technology | Markers | Read by |
|---|---|---|
| JavaScript / TypeScript (npm) | package.json, package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock, deno.lock, bower.json, angular.json | generator, package scanner, image scanner |
| .NET | *.sln, *.slnx, *.csproj, *.vbproj, *.fsproj, packages.lock.json, packages.config, packages.props, Directory.Packages.props, *.deps.json | generator, package scanner, image scanner |
| Python | requirements.txt, *requirements*.txt, pyproject.toml, setup.py, Pipfile.lock, poetry.lock, uv.lock, pdm.lock, pylock.toml, pylock.*.toml | generator, package scanner, image scanner |
| Go | go.mod, go.sum, Gopkg.lock | generator, package scanner, image scanner |
| Java (Maven, Gradle, sbt) | pom.xml, *pom.xml, build.gradle, build.gradle.kts, settings.gradle, settings.gradle.kts, gradle.lockfile, gradle.lockfile*, build.sbt, build.sbt.lock, verification-metadata.xml | generator, package scanner, image scanner |
| Rust | Cargo.toml, Cargo.lock | generator, package scanner, image scanner |
| PHP | composer.json, composer.lock | generator, package scanner, image scanner |
| Ruby | Gemfile, Gemfile.lock, Gemfile.next.lock, *.gemspec | generator, package scanner, image scanner |
| Dart / Flutter | pubspec.yaml, pubspec.yml, pubspec.lock | generator, package scanner, image scanner |
| C / C++ | CMakeLists.txt, *.cmake, conanfile.txt, conanfile.py, conan.lock, collider.lock | generator, package scanner, image scanner |
| Container / rootfs | Dockerfile, *Dockerfile*, Containerfile, *Containerfile* | generator |
| Conda environment | environment.yml, environment.yaml | image scanner |
| Swift / CocoaPods | Package.swift, Package.resolved, .package.resolved, Podfile, Podfile.lock | generator, package scanner, image scanner |
| Elixir | mix.exs, mix.lock | generator, package scanner, image scanner |
| Erlang | rebar.config, rebar.lock | generator, package scanner |
| Haskell | *.cabal, cabal.project, cabal.project.freeze, stack.yaml, stack.yaml.lock | generator, package scanner |
| Lua | *.rockspec, luarocks.lock | generator, package scanner |
| Nix | flake.nix, flake.lock | generator |
| OCaml | *.opam, *opam, dune-project, *.opam.locked | generator, package scanner |
| R | renv.lock | generator, package scanner |
| Julia | Project.toml, Manifest.toml | generator, image scanner |
| Clojure | deps.edn, project.clj | generator |
| Zig | build.zig.zon | generator |
| Gleam | gleam.toml, manifest.toml | generator |
| Mojo | mojoproject.toml, pixi.lock | generator |
| Crystal | shard.yml, shard.lock | generator |
| Nim | *.nimble, nimble.lock | generator |
| Perl | cpanfile, cpanfile.snapshot | generator |
| Elm | elm.json | generator |
| Spack | spack.lock | generator |

## Not markers

Binary and archive files are not markers, because a folder of build output
would then look like a project. These are read by the scanners when they are
inside a scanned project, but they do not identify a technology: `*.jar`,
`*.war`, `*.ear`, `*.dll`, `*.exe`, `*.so`, `*.ko`, `*.deb`, `*.rpm`, `*.tar.*`,
`*.zip`, `*.gguf`, `*.whl`, `*.egg`.

Infrastructure, AI-tool and editor files are not package ecosystems, so they are
not listed here (see `docs/sbom-prerequisites.md`).

## Lock files

Markers and lock files are separate. A lock file also identifies its technology
(it is listed as a marker), and it is the file that the hash rule reads.
