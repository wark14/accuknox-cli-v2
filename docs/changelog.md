# SBOM feature changelog

Branch `xbom-main` on `wark14/accuknox-cli-v2`. The feature is built on `sbom-certin-enrichment`
(merged to `main` through PR #535). This file lists what was built, changed, reversed and left open,
from the first request to the current state. For the feature reference (how each part works) see
[xbom-changes.md](xbom-changes.md). For detection markers see [detection-markers.md](detection-markers.md).
For stack prerequisites see [sbom-prerequisites.md](sbom-prerequisites.md).

## Commits on xbom-main

| Commit | Date | Summary |
|---|---|---|
| `f80c1c3` | 2026-12-01 | Technology-aware SBOM scanning, report, multi-SBOM output |
| `a84237a` | 2026-12-01 | Select every technology inside a monorepo project |
| `a250658` | 2026-12-01 | Share one scan per project; keep unverified hashes |

The first commit folds in the work from the earlier sessions. The branch was force-pushed once, from
`fbd3052` to `f80c1c3`, to remove a co-author line from history. That was approved for `xbom-main` on
the fork only. `main` and `nyrahul/main` were not changed.

## Phase 1: Planning and tool selection

- Compared cdxgen, trivy (imgscan) and syft (pkgscan) for each stack. cdxgen is the default engine.
- Order for a stack whose primary is cdxgen: cdxgen, then trivy, then syft. Each later engine runs only
  when the earlier result is incomplete.
- Output limited to CycloneDX 1.6 and SPDX. Other formats were dropped.
- Output that fails validation is kept under an `-invalid` name, with a validation log.
- Upstream tool names are replaced with knoxctl aliases in the BOM, the logs and the UI.
- Provenance labels are neutral: `primary`, `secondary`, `tertiary`.
- Decided: CBOM is out of scope for this work.

## Phase 2: Engine and output work

- Scanner selection per stack, with full mode that runs every engine and merges the results.
- Hash rule: hashes come from lock files. npm (SHA-512), .NET (`contentHash`), Cargo, uv and poetry
  are read.
- CERT-In coverage: each field is marked derived (written by the scan) or provided (from the platform or
  the user).
- Path-shaped components such as `../protobuf` are removed, and so are dependency links to them.
- Author of the BOM is AccuKnox. Engine defaults are removed from the metadata.
- Install Dependencies is an opt-in option (`--install-deps`), off by default, with an explanation box.
- The cdxgen `license-compliance` profile is on by default.
- Embedded tools: sbomgen (cdxgen 12.1.3, glibc build on Linux), pkgscan (syft 1.42.3) and the
  CycloneDX validator 0.33.1. imgscan is built from the trivy submodule. Staging is in
  `scripts/stagetools`, with sha256 checks.

## Phase 3: Detection and stacks

- 30 stacks: 29 package ecosystems plus the container stack.
- Markers come from the file lists of cdxgen, syft and trivy. Globs (`*.csproj`), exact names
  (`go.mod`) and suffixes (`.rockspec`) are supported.
- .NET detection added: `*.sln`, `*.slnx`, `*.vbproj`, `*.fsproj`, `packages.config`,
  `packages.props`, `Directory.Packages.props`, `*.deps.json`.
- Binary and archive files (`.jar`, `.dll`, `.zip`) are not markers.
- Conda stack added (`environment.yml`, `environment.yaml`).
- Markers that no tool reads were removed: `vcpkg.json`, `Pipfile`, `setup.cfg`.
- C/C++ no longer matches on `Makefile`.

## Phase 4: Report and UI

- SBOM page: scanner choice, technology picker, command preview, CERT-In editor next to the picker.
- Coverage widget with four tiles and a "View details" button that opens the report in a new tab.
- Report page: components grouped by up to three levels (source file, ecosystem, licence, coverage,
  hash, provenance), search, missing-fields and source-file filters, light and dark modes,
  and Save report as one offline HTML file. Print was removed.
- Technologies panel at the top of the Components tab, showing the files each technology read.
- Tables scroll sideways inside their box.
- Saved report bugs fixed: data placed after the page script made the report show "no data".

## Phase 5: Multi-SBOM output and batch signing

- Several technologies can be selected in one run. The output is one combined SBOM or one SBOM per
  technology (separate).
- SBOM names: separate files are `<folder>-<technology>.cdx.json`; the combined SBOM is named after the
  folder. The combined description lists the included folders.
- Batch signing: one ECDSA P-256 key per batch, shared by every SBOM in a separate run.
- SBOM cards: one per SBOM, each with coverage, preview, download, copy, publish and "View report".
  Batch bar with Publish all and Download all.
- Separate-output payload referenced itself and produced empty JSON. Fixed, with a test.

## Phase 6: Progress, logs and GitHub token

- Heartbeat line every 10 seconds during long engine steps ("still running, N s").
- Progress bar moves from 20% toward 79% during the engine step, with the elapsed time shown. Before
  this, it stayed at 20% and then jumped to 100%.
- Go module listing failures collapse into one warning that says the dependency graph is incomplete.
- GitHub rate-limit messages collapse into one hint to add a token under BOM Settings.
- The saved GitHub token is passed to every scanner process as `GITHUB_TOKEN` and `GH_TOKEN`.
- A Copy logs button on every log panel.

## Phase 7: Monorepo (projects and technologies)

- Each top-level folder with manifests is a project.
- Every technology detected in a project is listed, all selected by default. Selecting none is not
  allowed.
- Separate output gives one SBOM per technology. Combined output merges them into one SBOM.
- Earlier, each project scanned only its main technology. That was replaced, because the picker did
  not match what the user expected.
- CERT-In overrides, file names and the command preview use the per-technology key `path|stackId`.

## Phase 8: Browser behaviour fixes

- Expand all and Collapse all buttons on the Detected technology header.
- Technology cards start collapsed. Selected cards are highlighted.
- Files found is a collapsible, scrollable list with a Copy list button.
- Non-selected stacks show neutral prerequisites, not red "required" ones.
- Report: the Components toolbar (search, source file, filter, grouping levels) moved above the
  Technologies panel. It was below a long list, so it looked missing.

## Phase 9: Shared scan per project and hashes

- Technologies picked in the same project share one generator run. The folder is walked once, and the
  result is split by package type (npm, nuget, golang, pypi and so on) into one SBOM per technology.
- Container is never part of the shared run. It is still offered and run as its own item when selected. Making it run only when an image is named is not done yet (see open items).
- A technology with no components in the shared run is scanned on its own, with its fallbacks.
- Hashes: scanner hashes are kept in the SBOM. A hash is verified when a lock file confirms it. Each
  component carries `knoxctl:hash-verified` (`true` or `false`). Unverified hashes count as
  "without a verified hash" in coverage and in the report.
- The report shows Verified or Unverified in the Hash grouping and in the component details.
- Go hashes are kept and marked unverified. `go.sum` stores `h1` (dirhash) values, which the scanner's
  SHA-256 values cannot be matched to.

## Phase 10: Default excludes and label check (latest)

- Every scan skips folders that hold test output or copied libraries: `_results`, `test-results`,
  `TestResults`, `bower_components` and `wwwroot/lib`, at any depth, as a folder and as its contents.
  The list is in `pkg/bomgen/excludes.go`.
- The defaults reach all three engines: the generator (`--exclude`), imgscan (`--skip-dirs`) and
  pkgscan (`--exclude`). The generator did not receive any excludes before, not even the user's own.
- `node_modules` is not excluded. With no lock file, the generator reads the declared dependencies from
  it, and excluding it dropped them.
- Effect on the `abp` folder (JavaScript generator run): test-results and `bower_components` copies no
  longer appear (34 and 22 references removed). The component count fell from 2,972 to 2,964, because
  most of those copies were duplicates of components already listed. `wwwroot/lib` entries still appear
  as evidence on components that other manifests report.
- Verified on screen (Linux build): Unverified hash labels on a Go sample (5/5), Verified labels on the
  npm sample (5/5). The Python sample has no hashes, so it shows "No hash".

## Reversed or replaced

| Earlier decision | Current behaviour | Why |
|---|---|---|
| Each project scans its main technology only | Every technology is listed and selected | The picker did not match what users expected |
| Each technology scanned over the whole project | One shared run per project, split by package type | Repeated walks were slow, and each run started at the project root |
| Hashes not confirmed by a lock file were dropped | Kept and marked unverified | Users need to see the scanner's hashes; the flag makes the status clear |
| Go hashes were dropped | Kept and marked unverified | Same as above |
| Container ran in the auto flow for every project | Kept out of the shared run; still runs as its own item when selected | It returned nothing for folders with Dockerfiles only, and it duplicated packages. Off-by-default is planned, not done |
| Selected cards open by default | Selected cards highlighted and collapsed | Requested by the user |

## Known gaps and open items

- **Attribution in the report:** a technology's manifest often has no components attributed to it,
  because the scanner walked other folders. The report says "No components recorded from this file".
  The wording may need to say the scanner did not attribute any component to the file.
- **Container default:** the container item is still offered and run for projects that have Dockerfiles or images, and it runs in the auto flow. Planned: off by default, and only when an image is named.
- **Fallback behaviour:** technologies in the shared run do not fall back when the generator's result
  is incomplete. They fall back only when it returns no components.
- **Progress label:** each technology still shows "Scanning app-npm…" even when it came from the shared
  run.
- **Time limits:** no time limit per scanner step yet. A slow Go listing can run for many minutes.
- **Go toolchain:** the full Go dependency graph needs a working Go toolchain. Without it, the scan
  reads `go.mod` files.
- **Hash coverage:** only npm, .NET, Cargo, uv and poetry lock files are read. Pipfile.lock, yarn.lock,
  pnpm-lock.yaml, gradle.lockfile, composer.lock, Gemfile.lock, pubspec.lock and conan.lock are not.
  Components in those stacks keep their scanner hashes, unverified.
- **Maven:** counts are approximate.
- **Combined output:** components are labelled with stack ids.
- **Scheduled jobs:** still use the legacy path and do not get these features.
- **Per-SBOM CERT-In:** values are set before a scan. Changing them later needs a new scan.
- **SBOM page layout:** only partly redesigned.
- **Windows browser suite:** not run. The Windows server listens on Windows localhost, which WSL cannot
  reach, and binding it to all interfaces for the test was denied. The Windows API checks were run from
  PowerShell instead (see Tests and checks).
- **Container default:** still offered and run as its own item (see Phase 9).
- **Scan of a parent folder:** when no technology is picked, the scan runs on the folder itself. A
  parent folder with manifests only in subfolders gives 0 components from the generator, then falls back
  to the other engines, which also find nothing. This happens without the excludes too. The fix is to
  scan each detected project, as the monorepo picker does.
- **Report default:** Technologies cards for scanned stacks open by default, which differs from the
  "cards start collapsed" rule in xbom-changes.md. Not changed.

## Tests and checks

- Go tests pass for `pkg/ui`, `pkg/bomgen`, `pkg/sign` and `scripts/stagetools`.
- Browser suites on the Linux build: scan flow (10), logs and report (19), coverage widget (10),
  report features (15), project picker and SBOM cards (10), technology panel (9).
- Monorepo check on a fresh cache: separate gives one SBOM per technology, combined gives one SBOM,
  and deselecting a technology removes it from the preview.
- Verified and Unverified labels, on screen (Linux): 5/5 each.
- Windows API checks (PowerShell, against the Windows build): Go sample 1 component, Unverified; npm
  sample 69 components, all Verified; Python sample 2 components with no hashes; excludes test
  (`app` folder) keeps `left-pad` and drops the copy under `_results`.
- Not run: the Windows browser suite (see open items).

## Build artefacts

- Linux: `dist/knoxctl-linux-amd64` (about 594 MB, not committed)
- Windows: `dist/knoxctl-windows-amd64.exe` (about 494 MB, not committed)
- Both built with `GOEXPERIMENT=jsonv2`, sbomgen, pkgscan and cyclonedx embedded.
