# SBOM feature: full change log

Branch `xbom-main`, built on `sbom-certin-enrichment`. This document lists every change made in the SBOM work, from the first request to the final state.

## 1. Scanner selection

- Each technology is scanned by its default scanner: sbomgen (cdxgen), imgscan (trivy) or pkgscan (syft). Fallbacks run only when the first result is not complete.
- Full mode runs every scanner that supports the format and merges the results. Components carry provenance labels (primary, secondary, tertiary).
- Monorepos are handled by project: each top-level folder with manifests is a project. Every technology detected inside a project can be scanned, and all are selected by default. Each selected technology gets its own SBOM (separate) or is merged into one SBOM (combined).
- Technologies picked in the same project share one generator run. The folder is walked once; the result is split by package type (npm, nuget, golang, pypi and so on) into one SBOM per technology. Container is never part of the shared run; it runs only when an image is named. A technology with no components in the shared run is scanned on its own.
- Several technologies can be selected in one run. The output is either one combined SBOM or one SBOM per technology (separate).
- The cdxgen license profile (`--profile license-compliance`) is on by default. It fills licences for Go, C# and Python.
- Default excludes on every scan: `_results`, `test-results`, `TestResults`, `bower_components` and `wwwroot/lib` (test output and copied libraries). They reach the generator, imgscan and pkgscan. `node_modules` is not excluded, because the generator reads declared dependencies from it when there is no lock file. List: `pkg/bomgen/excludes.go`.
- Install Dependencies is an opt-in option (off by default). It passes `--install-deps` to the sbomgen step. A box explains what it does, how long it takes, what it gains and the cautions.
- `--no-install-deps` remains the default.

## 2. Output

- CycloneDX 1.6 and SPDX only. Output that fails validation is kept under an `-invalid` name, with a validation log.
- Upstream tool names are rewritten to knoxctl aliases (`sbomgen`, `pkgscan`, `imgscan`, `validator`) in the BOM and in the logs.
- The author of the BOM is AccuKnox. Engine defaults are removed from the metadata.
- SBOM names: separate files are `<folder>-<provenance>.cdx.json`; the combined SBOM is named after the folder. The metadata component name follows the same rule. The combined description lists the included folders.
- Path-shaped components (for example `../protobuf`, `./common`) are removed, and the log says how many were removed.
- Dependency links to removed components are removed too.

## 3. Hashes

- Scanner hashes are kept in the SBOM.
- A hash is verified when a lock file confirms it. npm (SHA-512 from `integrity`), .NET (`contentHash`), Cargo (`checksum`), uv and poetry (sha256) are read. A lock digest the scanner did not give is added and counted as verified.
- Each component with a hash carries the property `knoxctl:hash-verified` (`true` or `false`). An unverified hash is shown as unverified: it is counted under "Without a verified hash" in the coverage tile and the report.
- Go hashes are kept but unverified: `go.sum` stores `h1` (dirhash) values, which the scanner's SHA-256 values cannot be matched to.
- Stacks whose lock files are not read (for example Java, PHP, Ruby, Dart, C/C++) keep their scanner hashes, unverified.
- Each stack has a short check text: how to validate a hash against its lock file. It is shown in the info icon.

## 4. Detection

- 30 stacks: 29 package ecosystems and the container stack (see `docs/sbom-prerequisites.md`).
- Markers come from the file lists of cdxgen, syft and trivy. Markers may be file-name globs (`*.csproj`), exact names (`go.mod`) or suffixes (`.rockspec`).
- New markers for .NET: `*.sln`, `*.slnx`, `*.vbproj`, `*.fsproj`, `packages.config`, `packages.props`, `Directory.Packages.props`, `*.deps.json`.
- Binary and archive files (`.jar`, `.dll`, `.zip`, and similar) are not markers, so build output does not look like a project.
- Conda is a new stack (`environment.yml`, `environment.yaml`).
- Markers that no tool reads were removed: `vcpkg.json`, `Pipfile`, `setup.cfg`.
- C/C++ no longer matches on `Makefile`.
- Documentation: `docs/detection-markers.md`.

## 5. Requirements

- Each stack has requirements: a lock file and a toolchain, with a check, a fix command, and what the scan loses if it's missing.
- Requirements for stacks that are not being scanned are shown in neutral colours.
- Go toolchain is required for the full dependency graph.
- Documentation: `docs/sbom-prerequisites.md`.

## 6. CERT-In

- Each CERT-In field is marked as derived (written by the scan) or provided (from the platform or user), and shows the value written.
- The CERT-In box in the report lists what the scan filled and who authored the BOM.
- Per-SBOM CERT-In values: before a scan, each selected technology or project has an editor for the main fields. Blank fields use the shared CERT-In section.
- The scan cache includes the CERT-In values, so a cached result cannot hide new values.

## 7. Coverage and report

- Coverage widget: four tiles (derived CERT-In fields, component fields, components with gaps, components without a verified hash) and a "View details" button that opens the report in a new tab.
- The report:
  - Components can be grouped by source file, ecosystem, licence, coverage, hash or provenance, up to three levels.
  - Filters: search, missing fields, and a source-file filter. Clicking a file in the Technologies panel filters to it.
  - Technologies panel at the top of the Components tab: which technologies were scanned, and the files each one read.
  - "Source file not recorded" explains that the scanner did not record which manifest the components came from.
  - Tables scroll sideways inside their box.
  - Save report writes one HTML file that opens offline. Print was removed.
  - Light and dark modes.
  - Each separate BOM's report shows only its own project's stacks and files.
  - Hash requirement is shown in an info icon with a short tooltip.
- The report is opened per BOM, from the SBOM card.

## 8. SBOM page

- Technology picker: one checkbox per detected stack in a single folder. In a monorepo, the picker groups the technologies under each project, and all are selected by default. "Select all" and "Only the main one" are available.
- Combined or separate choice, required when more than one item is selected.
- Command preview: one command per selected item.
- Detected technology panel:
  - Cards follow the picker: a card is highlighted when its stack will be scanned.
  - Cards start collapsed.
  - Expand all and Collapse all buttons.
  - Files found is a collapsible, scrollable list with a Copy list button.
  - Requirements for non-scanned stacks are neutral.
- SBOM results are collapsible cards, one per SBOM, each with coverage, output preview, download, copy, publish and "View report".
- Batch bar: Publish all and Download all.
- Batch signing: with signing on, every SBOM in a separate run is signed with one key pair; all cards show the same public key.
- Install Dependencies option box, and the CERT-In editor next to the picker.

## 9. Progress and logs

- A heartbeat line ("still running, N s") every 10 seconds during long engine steps.
- The progress bar moves during the engine step (20% rising to 79%), and the label shows the elapsed time.
- A Copy logs button on every log panel.
- Go module listing failures collapse into one warning that says the dependency graph is incomplete.
- GitHub rate-limit messages collapse into one hint: add a GitHub token under BOM Settings.

## 10. GitHub token

- The existing GitHub token field (BOM Settings, Git Repository Access) is now passed to every scanner process as `GITHUB_TOKEN` and `GH_TOKEN`.
- Without a token, the environment is unchanged.

## 11. Tools and release

- sbomgen (cdxgen 12.1.3), pkgscan (syft 1.42.3) and cyclonedx (validator 0.33.1) are embedded in the knoxctl binary.
- `scripts/stagetools` downloads each tool for the target platform from `pkg/tools/tools.yaml`, checks its sha256, and stages it. Builds fail when a hash is missing.
- Linux sbomgen uses the glibc build (the musl build exits with status 127 on glibc hosts).
- imgscan is built from the trivy submodule.
- Makefile: govvv removed (version from git and date); global `GOEXPERIMENT=jsonv2` export removed; the staging step runs before the imgscan build.
- `.gitignore`: staging cache, the validator binary and Windows binaries.
- The engine versions are part of the scan cache key.

## 12. Dependency and library changes

- godbus: a local fork in `third_party/godbus-dbus`, wired with a `replace` in `go.mod`. It fixes a startup panic on Linux without a D-Bus session.
- The fork stays. An attempt to remove it by pinning a newer Pulsar was reverted. Keyring still pins the old godbus.

## 13. Fixes found during testing

- Install-dependencies handler was missing after a rewrite. Restored. Every inline handler is now checked.
- Separate-output payload referenced itself, so the JSON was empty. Fixed, with a test that encodes it.
- Saved report showed "no data", because the data was placed after the page script. Fixed.
- Stale in-page detail view tests replaced with the report-tab checks.
- Cargo.lock appeared as a version-less component. The path cleanup now removes it.
- Scan cache ignored CERT-In values. Fixed.
- Progress bar stopped at 20% during long engine steps. Fixed.

## 14. Tests

- Go test functions: 160, across 19 test files, passing (`pkg/bomgen`, `pkg/ui`, `pkg/tools`, `pkg/sign`, `scripts/stagetools`).
- Browser suites run against the Linux build: scan flow (10), logs and report (19), coverage widget (10), report features (15), project picker and SBOM cards (10).
- Windows: API checks (report page, scripts, separate and combined output, embedded tools).

## 15. Known gaps

- Go: the dependency listing needs a working Go toolchain. Without it, the scan falls back to `go.mod`, and Go hashes cannot be verified.
- Scheduled jobs use the legacy path and do not get these features.
- Combined output labels components with stack ids.
- Maven counts are approximate. `Pipfile.lock` hashes are not read.
- Per-SBOM CERT-In values are set before a scan. Changing them later means scanning again.
- The SBOM page layout is only partly redesigned.
- Windows browser test not run.

## 16. Stats

| Measure | Value |
|---|---|
| Stacks | 30 (29 package ecosystems + container) |
| Go test functions | 160 (19 test files) |
| Tracked files changed | 9 |
| New files | about 40 (code, tests, docs, scripts) |
| SBOM Go code | about 6,000 lines |
| UI | `index.html` about 3,500 lines; `report.html` about 750; split scripts in `pkg/ui/static/js/` |
| Binaries | Linux about 594 MB; Windows about 494 MB (not committed) |
