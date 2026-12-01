# SBOM prerequisites by technology

This matrix covers the technologies knoxctl detects. For each one it lists what
the three scanners support, which lock files are read, where a verifiable hash
comes from, and what the scan loses when a requirement is missing.

The scanners are the generator (cdxgen), the package scanner (syft) and the image
scanner (trivy). knoxctl shows only its own names (`sbomgen`, `pkgscan`, `imgscan`)
to users, so this document is the only place the upstream names appear.

Sources: the cdxgen project-types document (`docs/PROJECT_TYPES.md` in the cdxgen
repository), syft's cataloger list (`pkgscan cataloger list`), and the trivy
language analyzers in `pkg/imagescan/trivy/pkg/fanal/analyzer/language`.

## Matrix

| Technology | Generator (cdxgen) | Package scanner (syft) | Image scanner (trivy) | Lock files read | Hashes | Requirement → if missing |
|---|---|---|---|---|---|---|
| JavaScript / TypeScript (npm, Angular) | npm, pnpm, yarn, bun, deno lock files; transitives | javascript-lock-cataloger | nodejs analyzer | `package-lock.json` (also `yarn.lock`, `pnpm-lock.yaml`, `npm-shrinkwrap.json` in the generator) | SHA-512 from `package-lock.json` `integrity` | Lock file → no hashes, tree may be incomplete. node_modules → licence data limited. Node/npm → install-deps cannot run. |
| .NET (C#, F#, VB) | `.csproj`, `.sln`; no transitives | dotnet-packages-lock-cataloger | dotnet analyzer | `packages.lock.json` | SHA-512 `contentHash` | Lock file → no hashes. .NET SDK → install-deps cannot run, transitives may be missing. |
| Python | pyproject, setup.py, requirements.txt, Pipfile.lock, poetry.lock; transitives | python-package-cataloger, python-installed-package-cataloger | python analyzer | `uv.lock`, `poetry.lock`, `Pipfile.lock` | SHA-256 per file from `uv.lock` / `poetry.lock` | Lock file → no hashes, versions may be unpinned. Python → install-deps cannot run. |
| Go | go.mod, go.sum; transitives | go-module-file-cataloger, go-module-binary-cataloger | golang analyzer | `go.sum` | none verifiable (`go.sum` uses h1 dirhash) | Go toolchain → the graph is read from go.mod by hand, so it can be incomplete and list paths as modules. |
| Java (Maven, Gradle) | pom.xml, build.gradle(.kts), gradle.lockfile; transitives | java-pom-cataloger, java-gradle-lockfile-cataloger | java analyzer | `gradle.lockfile`; `pom.xml` is read for declared dependencies | none (Maven publishes `.sha1` files that need a registry lookup) | Maven or Gradle → transitives may be missing. |
| Rust | Cargo.toml, Cargo.lock; transitives | rust-cargo-lock-cataloger | rust analyzer | `Cargo.lock` | SHA-256 `checksum` | Lock file → no hashes; dependencies read from Cargo.toml only. |
| PHP | composer; transitives | php-composer-lock-cataloger | php analyzer | `composer.lock` | empty `dist.shasum` for the tested package, so none | Lock file → no hashes. Composer → installed packages not read. |
| Ruby | Gemfile.lock, gemspec; no transitives | ruby-gemfile-cataloger | ruby analyzer | `Gemfile.lock` | none (no checksums in the lock file) | Lock file → gems read from the Gemfile only. Bundler → installed gems not read. |
| Dart / Flutter | pubspec.lock; transitives | dart-pubspec-lock-cataloger | dart analyzer | `pubspec.lock` | none recorded | Lock file → transitives may be missing. Dart SDK → install-deps cannot run. |
| C / C++ | conan.lock, conanfile.txt, CMakeLists.txt; transitives | conan-cataloger | c analyzer | `conan.lock`, `vcpkg.json` | none | Lock file → only declared packages are listed, none hashed. |
| Container / rootfs | Dockerfile, image types | (image cataloging) | image scanning | none | none | Image or rootfs → only the Dockerfile is read; packages inside the image are not listed. |
| Swift / CocoaPods | swift, ios, macos, swiftpm types; Package.resolved, Podfile | swift lock catalogers | swift analyzer | `Package.resolved`, `Podfile.lock` | none | Lock file → versions may be unpinned. Swift toolchain → install-deps cannot run. |
| Elixir | elixir, hex, mix; mix.lock | mix.lock cataloger | elixir analyzer | `mix.lock` | checksum per package, not read | Lock file → transitives may be missing. Elixir → install-deps cannot run. |
| Erlang (rebar3) | erlang, rebar, rebar3; rebar.lock | rebar.lock cataloger | none | `rebar.lock` | none | Lock file → transitives may be missing. |
| Haskell | haskell, cabal, stack; cabal.project.freeze, stack.yaml.lock | — | none | `cabal.project.freeze`, `stack.yaml.lock` | none | Lock file → versions come from .cabal ranges. |
| Lua (LuaRocks) | lua, luarocks; *.rockspec, luarocks.lock | lua-rock cataloger | none | `luarocks.lock` | none | Lock file → transitives may be missing. |
| Nix (flakes) | nix, nixos, flake; flake.nix, flake.lock | nix cataloger | none | `flake.lock` | narHash per input, not read | Lock file → inputs are not pinned. |
| OCaml (opam, dune) | ocaml, opam, dune; *.opam, *.opam.locked | opam cataloger | none | `*.opam.locked` | none | Lock files → versions may be unpinned. |
| R (renv) | r, cran, renv; renv.lock | r package cataloger | none | `renv.lock` | none | Lock file → packages not pinned. |
| Julia | julia; Project.toml, Manifest.toml | — | julia analyzer | `Manifest.toml` | git-tree hashes, not read | Lock file → transitives may be missing. |
| Clojure | clojure, edn, leiningen; deps.edn, project.clj | — | none | none | none | No lock file → versions may float. |
| Zig | zig, zon; build.zig.zon | — | none | none | own hashes, not read | Toolchain → install-deps cannot run. |
| Gleam | gleam; gleam.toml, manifest.toml | — | none | `manifest.toml` | not read | Lock file → transitives may be missing. |
| Mojo | mojo; mojoproject.toml, pixi.lock | — | none | `pixi.lock` | not read | Lock file → list may change between scans. |
| Crystal | crystal, shards; shard.yml, shard.lock | — | none | `shard.lock` | none | Lock file → transitives may be missing. |
| Nim (nimble) | nim, nimble; *.nimble, nimble.lock | — | none | `nimble.lock` | not read | Lock file → transitives may be missing. |
| Perl (CPAN, Carton) | perl, cpan, carton; cpanfile, cpanfile.snapshot | — | none | `cpanfile.snapshot` | none | Lock file → transitives may be missing. |
| Elm | elm; elm.json | — | none | none | none | Toolchain → install-deps cannot run. |
| Spack | spack; spack.lock | — | none | `spack.lock` | not read | Lock file → package list not pinned. |

## Not package ecosystems (not detected)

These types from the three tools describe something other than a package list,
so they are not stacks. They need their own scan modes:

- Infrastructure as code: Terraform and OpenTofu, Helm, Open API, Google Cloud Build, GitHub Actions, Dynamic trace.
- AI and agent files: AI BOM, AI skills, MCP configuration, agentic CLI tools, AI authorship.
- Mobile and binary artifacts: Android APK/AAB, JAR and cache archives, binaries, Electron ASAR, Caxa, Hardware BOM.
- Editor and browser extensions: VS Code, Chrome, Jenkins plugins.
- Operating systems and containers: OS packages and images (handled by the image scanner stack).

## Not yet covered

- Scala and sbt projects are detected through build.sbt and build.sbt.lock, but have no generator project type of their own.
- Kotlin and Groovy are read through the Java stack, not as separate stacks.

## Notes

- **Makefile is not a C/C++ marker.** Make is used by many projects that are not C/C++, so detection no longer matches it.
- **Python lock files:** the hash reader covers `uv.lock` and `poetry.lock`. `Pipfile.lock` is detected but its hashes are not read yet.
- **Install Dependencies** applies to the generator step for every stack. It needs the package manager for that stack on PATH (see the matrix).
- The check for each requirement is one of: a file in the folder (`file:`), a folder (`dir:`), a program on PATH (`bin:`), or any one of several files (`any:`). Each requirement in the app states what is lost when it is missing.
