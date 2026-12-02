// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/accuknox/accuknox-cli-v2/pkg/bomgen"
	"github.com/accuknox/accuknox-cli-v2/pkg/tools"
)

// autoRequest is the body of POST /api/sbom/auto.
type autoRequest struct {
	Path    string              `json:"path"`
	Format  string              `json:"format"`  // cyclonedx-json | spdx-json
	Mode    string              `json:"mode"`    // auto | full
	Exclude string              `json:"exclude"` // comma-separated
	Enrich  bomgen.EnrichParams `json:"enrich"`
	// InstallDeps lets the generator install the project's dependencies first.
	InstallDeps bool `json:"installDeps"`
	// Stacks to scan (ids). Empty means the dominant stack only.
	Stacks []string `json:"stacks"`
	// Projects to scan (folder names, "." for the root). Each project is scanned
	// with its own main stack. Used when Items is empty.
	Projects []string `json:"projects"`
	// Items are the technologies to scan, as "project|stackId". When set, Projects
	// and Stacks are ignored.
	Items []string `json:"items"`
	// EnrichByTag holds CERT-In overrides for one SBOM, keyed by its provenance tag.
	EnrichByTag map[string]bomgen.EnrichParams `json:"enrichByTag"`
	// Layout for several stacks: "combined" (one BOM) or "separate" (one BOM each).
	Layout string `json:"layout"`
	signReq
}

// stackReport is one entry of the requirements panel.
type stackReport struct {
	ID          string                `json:"id"`
	Label       string                `json:"label"`
	Engine      string                `json:"engine"`
	Files       []string              `json:"files"`
	Lockfile    bool                  `json:"lockfile"`
	LockEntries int                   `json:"lockEntries"`
	Prereqs     []bomgen.PrereqStatus `json:"prereqs"`
	HashSource  bomgen.HashSource     `json:"hashSource"`
	Dominant    bool                  `json:"dominant"`
}

// handleSBOMDetect reports the stacks found under a path, the requirements for
// each, and whether each prerequisite is met. It only reads the folder.
func (s *Server) handleSBOMDetect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, "invalid request: "+err.Error())
		return
	}
	root, err := resolveRoot(req.Path)
	if err != nil {
		writeErr(w, err.Error())
		return
	}
	dets, err := bomgen.Detect(root)
	if err != nil {
		writeErr(w, "could not read folder: "+err.Error())
		return
	}
	dominant := dominantStack(dets)

	reports := make([]stackReport, 0, len(dets))
	for _, d := range dets {
		rep := stackReport{
			ID:          d.Stack.ID,
			Label:       d.Stack.Label,
			Engine:      d.Stack.Engine,
			Files:       d.Files,
			Lockfile:    d.Lockfile,
			LockEntries: bomgen.LockEntries(root, d.Stack),
			HashSource:  d.Stack.HashSource,
			Dominant:    d.Stack.ID == dominant,
		}
		for _, p := range d.Stack.Prereqs {
			rep.Prereqs = append(rep.Prereqs, bomgen.CheckPrereq(p, root))
		}
		reports = append(reports, rep)
	}
	projects, _ := projectReports(root)
	writeJSON(w, map[string]interface{}{
		"root":     root,
		"dominant": dominant,
		"stacks":   reports,
		"projects": projects,
	})
}

// handleSBOMAuto runs the automatic SBOM path (mode "auto") or the merged full
// scan (mode "full"). Progress streams as SSE events. The complete payload
// carries the BOM, its validation result, and whether it came from the cache.
func (s *Server) handleSBOMAuto(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req autoRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, "invalid request: "+err.Error())
		return
	}
	if req.Format == "" {
		req.Format = bomgen.FormatCycloneDX
	}
	if req.Mode == "" {
		req.Mode = "auto"
	}
	if req.Format != bomgen.FormatCycloneDX && req.Format != bomgen.FormatSPDX {
		writeErr(w, "format must be cyclonedx-json or spdx-json")
		return
	}

	send, flush, ok := sseInit(w)
	if !ok {
		return
	}
	// The heartbeat and the engine output write from different goroutines, so the
	// response is written through one lock.
	var outMu sync.Mutex
	rawSend, rawFlush := send, flush
	send = scrubbedSend(func(event string, data interface{}) {
		outMu.Lock()
		defer outMu.Unlock()
		rawSend(event, data)
	})
	flush = func() {
		outMu.Lock()
		defer outMu.Unlock()
		rawFlush()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()

	send("progress", progress(5, "Reading source folder…"))
	flush()
	root, err := resolveRoot(req.Path)
	if err != nil {
		send("error", errMsg(err))
		flush()
		return
	}
	dets, err := bomgen.Detect(root)
	if err != nil {
		send("error", errMsg(fmt.Errorf("could not read folder: %w", err)))
		flush()
		return
	}
	if len(dets) == 0 {
		send("error", errMsg(fmt.Errorf("no supported manifest or lock file found under %s", root)))
		flush()
		return
	}
	if len(req.Items) > 0 || len(req.Projects) > 0 {
		runItems(ctx, req, root, send, flush)
		flush()
		return
	}
	stacks, err := selectStacks(dets, req.Stacks)
	if err != nil {
		send("error", errMsg(err))
		flush()
		return
	}
	if len(stacks) > 1 && req.Layout != "combined" && req.Layout != "separate" {
		send("error", errMsg(fmt.Errorf("more than one stack is selected: choose combined or separate")))
		flush()
		return
	}
	excludes := bomgen.WithDefaultExcludes(splitList(req.Exclude))
	scans := make([]*stackScan, 0, len(stacks))
	for i, st := range stacks {
		send("progress", progress(10+80*i/len(stacks), "Scanning "+st.Label+"…"))
		flush()
		sc, err := scanStack(ctx, req, root, dets, st, st.ID, excludes, send, flush)
		if err != nil {
			send("error", errMsg(fmt.Errorf("%s: %w", st.Label, err)))
			flush()
			return
		}
		sc.Tag = st.ID
		sc.Detect = reportStacks(dets, map[string]bool{st.ID: true})
		scans = append(scans, sc)
	}
	switch {
	case len(scans) == 1:
		send("complete", scanPayload(scans[0], root, req.signReq, nil))
	case req.Layout == "separate":
		sendSeparate(send, flush, root, req, scans)
	default:
		sendCombined(ctx, send, flush, root, req, scans)
	}
	flush()
}

// runAuto tries the engines in order and stops at the first sufficient result.
// If none is sufficient, the largest result is kept.
func runAuto(ctx context.Context, stack bomgen.Stack, root, format string, excludes []string, installDeps bool,
	send sendFn, flush func()) ([]byte, string, []map[string]interface{}, error) {
	lock := bomgen.LockEntries(root, stack)
	var best []byte
	bestEngine := ""
	bestCount := -1
	var attempts []map[string]interface{}

	for _, engine := range bomgen.EngineOrder(stack) {
		if !bomgen.EngineSupportsFormat(engine, format) {
			continue
		}
		send("progress", progress(20, "Scanning with "+engine+"…"))
		flush()
		data, err := runEngine(ctx, engine, stack, root, format, excludes, installDeps, send, flush)
		attempt := map[string]interface{}{"engine": engine}
		if err != nil {
			attempt["status"] = "failed"
			attempt["error"] = err.Error()
			attempts = append(attempts, attempt)
			send("log", map[string]interface{}{"line": "⚠ " + engine + " failed: " + err.Error()})
			flush()
			continue
		}
		count := bomgen.CountComponents(data)
		attempt["status"] = "ok"
		attempt["components"] = count
		attempts = append(attempts, attempt)

		if count > bestCount {
			best, bestEngine, bestCount = data, engine, count
		}
		if bomgen.Sufficient(count, lock) {
			return data, engine, attempts, nil
		}
		send("log", map[string]interface{}{"line": fmt.Sprintf("%s returned %d components; trying the next engine", engine, count)})
		flush()
	}
	if best == nil {
		return nil, "", attempts, fmt.Errorf("no engine produced output for this stack")
	}
	return best, bestEngine, attempts, nil
}

// runFull runs every engine that supports the format, merges the results with
// provenance labels, and returns the merged document.
func runFull(ctx context.Context, stack bomgen.Stack, root, format string, excludes []string, installDeps bool,
	send sendFn, flush func()) ([]byte, *bomgen.MergeStats, []map[string]interface{}, error) {
	var docs []bomgen.LabeledDoc
	var attempts []map[string]interface{}
	// Labels follow the engine, not its position, so a missing engine (for example
	// no CycloneDX generator for SPDX) does not shift the other labels.
	labelOf := map[string]string{}
	for _, le := range bomgen.LabelEngines {
		labelOf[le.Engine] = le.Label
	}
	for _, engine := range bomgen.EngineOrder(stack) {
		if !bomgen.EngineSupportsFormat(engine, format) {
			attempts = append(attempts, map[string]interface{}{"engine": engine, "status": "skipped", "reason": "format not supported"})
			continue
		}
		label := labelOf[engine]
		send("progress", progress(20+10*len(docs), "Scanning ("+label+")…"))
		flush()
		data, err := runEngine(ctx, engine, stack, root, format, excludes, installDeps, send, flush)
		attempt := map[string]interface{}{"engine": engine, "label": label}
		if err != nil {
			attempt["status"] = "failed"
			attempt["error"] = err.Error()
			attempts = append(attempts, attempt)
			continue
		}
		attempt["status"] = "ok"
		attempt["components"] = bomgen.CountComponents(data)
		attempts = append(attempts, attempt)
		docs = append(docs, bomgen.LabeledDoc{Label: label, Data: data})
	}
	if len(docs) == 0 {
		return nil, nil, attempts, fmt.Errorf("no engine produced output for this stack")
	}

	send("progress", progress(75, "Merging results…"))
	flush()
	var (
		merged []byte
		stats  bomgen.MergeStats
		err    error
	)
	if format == bomgen.FormatSPDX {
		merged, stats, err = bomgen.MergeSPDX(docs)
	} else {
		merged, stats, err = bomgen.MergeCycloneDX(docs)
	}
	if err != nil {
		return nil, nil, attempts, fmt.Errorf("merge failed: %w", err)
	}
	return merged, &stats, attempts, nil
}

// runEngine runs one engine through knoxctl and returns its output after the
// same branding step the single-engine path uses. A non-zero exit is accepted
// when the output file was written, because the engine can report a validation
// warning while still producing a usable file.
func runEngine(ctx context.Context, engine string, stack bomgen.Stack, root, format string,
	excludes []string, installDeps bool, send sendFn, flush func()) ([]byte, error) {
	return runEngineArgs(ctx, engine, format, send, flush, func(out string) ([]string, error) {
		return bomgen.EngineArgsOpts(engine, stack, root, format, out, excludes, installDeps)
	})
}

// runEngineArgs runs one engine with the arguments build returns for the output
// file it is given, then cleans the output. runEngine and the project run use it.
func runEngineArgs(ctx context.Context, engine, format string, send sendFn, flush func(),
	build func(out string) ([]string, error)) ([]byte, error) {
	tmp, err := os.MkdirTemp("", "knoxctl-auto-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	out := filepath.Join(tmp, "out.json")

	args, err := build(out)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, resolveKnoxctl(), args...) // #nosec G204 — fixed engine names, paths from Detect
	cmd.Env = engineEnv(loadAppConfig().Git.GitHubToken, os.Environ())
	lw := &lineWriter{send: send, flush: flush, event: "log"}
	cmd.Stdout = lw
	cmd.Stderr = lw
	// Heartbeat: a long silent engine step would look stuck, so say it is still running.
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		started := time.Now()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				secs := int(time.Since(started).Seconds())
				send("log", map[string]string{"line": fmt.Sprintf("… %s still running (%ds)", engine, secs)})
				// Move the bar while the engine runs: 20% at the start, +1 every 5 s, held below 80%
				// so the final steps (merge, validate, done) still show progress.
				pct := 20 + secs/5
				if pct > 79 {
					pct = 79
				}
				send("progress", progress(pct, fmt.Sprintf("Scanning with %s… (%ds)", engine, secs)))
				flush()
			}
		}
	}()
	runErr := cmd.Run()
	close(done)

	data, readErr := os.ReadFile(out) // #nosec G304 — inside our temp dir
	if readErr != nil || len(data) == 0 {
		if runErr != nil {
			return nil, fmt.Errorf("exit: %w", runErr)
		}
		return nil, fmt.Errorf("no output written")
	}
	if runErr != nil {
		send("log", map[string]interface{}{"line": "⚠ " + engine + " exited with an error but wrote output; keeping it"})
		flush()
	}
	bom := rebrandEngine(data, engine, format)
	if format == bomgen.FormatCycloneDX {
		cleaned, names, cerr := bomgen.DropPathArtifacts(bom)
		if cerr == nil && len(names) > 0 {
			send("log", map[string]string{"line": fmt.Sprintf("⚠ removed %d entries that are file paths, not packages: %s", len(names), previewNames(names))})
			flush()
			bom = cleaned
		}
	}
	return bom, nil
}

// previewNames lists up to five names for a log line.
func previewNames(names []string) string {
	if len(names) > 5 {
		return strings.Join(names[:5], ", ") + " and more"
	}
	return strings.Join(names, ", ")
}

// rebrandEngine strips engine identity from one engine's output so the final
// BOM shows only knoxctl. It runs before any merge.
func rebrandEngine(data []byte, engine, format string) []byte {
	if engine == bomgen.EngineImgscan {
		data = bomgen.StripDepthBranding(data, format)
	} else {
		data = rebrandSBOM(data)
	}
	s := string(data)
	if format == bomgen.FormatSPDX {
		s = spdxEngineReplacer.Replace(s)
	}
	s = strings.ReplaceAll(s, "@cyclonedx/cdxgen", "knoxctl")
	s = strings.ReplaceAll(s, "cdxgen", "knoxctl")
	return []byte(s)
}

// spdxEngineReplacer removes engine identity that SPDX output carries outside
// the places StripDepthBranding and rebrandSBOM look at: the document namespace
// and the per-package annotations the engine adds.
var spdxEngineReplacer = strings.NewReplacer(
	"Tool: trivy-dev", "Tool: knoxctl",
	"Tool: trivy", "Tool: knoxctl",
	"http://trivy.dev/", "https://accuknox.com/spdx/",
	"https://trivy.dev/", "https://accuknox.com/spdx/",
	"trivy.dev", "accuknox.com",
)

// validateOutput checks the final document. CycloneDX goes through the external
// validator (skipped when absent); SPDX goes through the structural check.
func validateOutput(ctx context.Context, bom []byte, format string, send sendFn, flush func()) map[string]interface{} {
	if format == bomgen.FormatSPDX {
		errs := bomgen.ValidateSPDXJSON(bom)
		res := map[string]interface{}{
			"specVersion": "SPDX-2.3",
			"valid":       len(errs) == 0,
			"skipped":     false,
			"errors":      errs,
		}
		if len(errs) == 0 {
			send("log", map[string]interface{}{"line": "✓ SPDX structural check passed"})
		} else {
			send("log", map[string]interface{}{"line": fmt.Sprintf("✗ SPDX check: %d problem(s), see validation log", len(errs))})
		}
		flush()
		return res
	}
	res := validateCycloneDX(ctx, bom, send, flush)
	if msgs, ok := res["output"].(string); ok && !res["valid"].(bool) && !res["skipped"].(bool) {
		res["errors"] = strings.Split(msgs, "\n")
	}
	return res
}

// writeValidationLog stores the validation errors next to the cache entry. The
// log uses neutral labels only; engine names are not written here.
func writeValidationLog(key string, validation map[string]interface{}) (string, error) {
	dir, err := cacheDir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, key+".validation.log")
	var b strings.Builder
	fmt.Fprintf(&b, "validation: failed\ngenerated: %s\n", time.Now().UTC().Format(time.RFC3339))
	if spec, ok := validation["specVersion"].(string); ok {
		fmt.Fprintf(&b, "spec: %s\n", spec)
	}
	b.WriteString("\n")
	if errs, ok := validation["errors"].([]string); ok {
		for _, e := range errs {
			b.WriteString(e + "\n")
		}
	} else if errs, ok := validation["errors"].([]interface{}); ok {
		for _, e := range errs {
			fmt.Fprintf(&b, "%v\n", e)
		}
	}
	// The raw validator output is written only when no structured error list
	// was produced, so the same text is not logged twice.
	_, hasErrs := validation["errors"]
	if out, ok := validation["output"].(string); ok && out != "" && !hasErrs {
		b.WriteString("\n" + out + "\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// outputFileName builds the download name. Invalid output gets an -invalid
// suffix so it cannot be mistaken for a valid BOM.
func outputFileName(root, format string, valid bool) string {
	base := filepath.Base(root)
	if base == "" || base == "." || base == string(filepath.Separator) {
		base = "project"
	}
	kind := "sbom"
	ext := ".cdx.json"
	if format == bomgen.FormatSPDX {
		ext = ".spdx.json"
	}
	name := base + "-" + kind + "-" + time.Now().UTC().Format("20060102-150405")
	if !valid {
		name += "-invalid"
	}
	return name + ext
}

// resolveRoot turns the request path into an absolute, existing directory.
func resolveRoot(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		p = "."
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("path not found: %s", p)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("path is not a folder: %s", p)
	}
	return abs, nil
}

// dominantStack picks the stack with the most detected files; ties go to the
// first in table order.
func dominantStack(dets []bomgen.Detection) string {
	best := ""
	most := -1
	for _, d := range dets {
		if len(d.Files) > most {
			best, most = d.Stack.ID, len(d.Files)
		}
	}
	return best
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ── cache ───────────────────────────────────────────────────────────────────

// cacheSchema is bumped when the cached output format changes.
const cacheSchema = "1"

type cacheMeta struct {
	Engine     string                   `json:"engine"`
	Validation map[string]interface{}   `json:"validation"`
	FileName   string                   `json:"fileName"`
	Attempts   []map[string]interface{} `json:"attempts"`
	Merge      *bomgen.MergeStats       `json:"merge,omitempty"`
}

// validationPassed reports whether a validation result counts as valid. A
// skipped validator (not installed) is not treated as a failure.
func validationPassed(v map[string]interface{}) bool {
	valid, _ := v["valid"].(bool)
	skipped, _ := v["skipped"].(bool)
	return valid || skipped
}

// cacheDir returns the SBOM cache directory, ~/.accuknox-config/sbom-cache,
// the same parent folder the tools manager uses.
func cacheDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".accuknox-config", "sbom-cache")
	if err := os.MkdirAll(dir, 0o700); err != nil { // #nosec G301
		return "", err
	}
	return dir, nil
}

// cacheKey hashes everything that changes the output: the absolute root, the
// mode, the format, the chosen stack, and the content of every detected file.
// Editing a manifest or lock file therefore produces a new key.
func cacheKey(root string, stack bomgen.Stack, req autoRequest, dets []bomgen.Detection) string {
	h := sha256.New()
	fmt.Fprintf(h, "schema=%s\nbuild=%s\nengines=%s\nroot=%s\nmode=%s\nformat=%s\nstack=%s\nexclude=%s\ninstall=%t\n",
		cacheSchema, buildStamp(), tools.ManifestHash(), root, req.Mode, req.Format, stack.ID, req.Exclude, req.InstallDeps)
	// CERT-In values change the BOM, so they are part of the key.
	enrich, _ := json.Marshal(req.Enrich)
	byTag, _ := json.Marshal(req.EnrichByTag)
	fmt.Fprintf(h, "enrich=%s\nbytag=%s\n", enrich, byTag)
	var files []string
	for _, d := range dets {
		for _, f := range d.Files {
			files = append(files, f)
		}
	}
	sort.Strings(files)
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(root, f)) // #nosec G304 — detected files under root
		if err != nil {
			continue
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(h, "%s=%s\n", f, hex.EncodeToString(sum[:]))
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// buildStamp identifies this knoxctl binary. A new build changes the output of
// the generator and the merge, so stored results from an older build must not be
// reused. The executable's size and modification time change on every build.
func buildStamp() string {
	exe, err := os.Executable()
	if err != nil {
		return "unknown"
	}
	info, err := os.Stat(exe)
	if err != nil {
		return "unknown"
	}
	return fmt.Sprintf("%d-%d", info.Size(), info.ModTime().UnixNano())
}

func cacheStore(key string, bom []byte, meta cacheMeta) error {
	dir, err := cacheDir()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, key+".json"), bom, 0o600); err != nil {
		return err
	}
	mb, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, key+".meta.json"), mb, 0o600)
}

func cacheLoad(key string) ([]byte, cacheMeta, bool) {
	var meta cacheMeta
	dir, err := cacheDir()
	if err != nil {
		return nil, meta, false
	}
	bom, err := os.ReadFile(filepath.Join(dir, key+".json")) // #nosec G304 — key is a hex digest
	if err != nil {
		return nil, meta, false
	}
	mb, err := os.ReadFile(filepath.Join(dir, key+".meta.json")) // #nosec G304
	if err != nil {
		return nil, meta, false
	}
	if json.Unmarshal(mb, &meta) != nil {
		return nil, meta, false
	}
	return bom, meta, true
}

// engineEnv is the environment for an engine process. A saved GitHub token is
// passed as GITHUB_TOKEN and GH_TOKEN, so GitHub lookups are authenticated and not
// held to the anonymous rate limit. Without a token the environment is unchanged.
func engineEnv(githubToken string, base []string) []string {
	t := strings.TrimSpace(githubToken)
	if t == "" {
		return base
	}
	return append(base, "GITHUB_TOKEN="+t, "GH_TOKEN="+t)
}

// logToolNames maps the upstream tool names that appear in engine output to the
// knoxctl aliases. Only the aliases may reach the page.
var logToolNames = strings.NewReplacer(
	"cdxgen", "sbomgen", "CDXgen", "sbomgen",
	"syft", "pkgscan", "Syft", "pkgscan",
	"trivy", "imgscan", "Trivy", "imgscan",
	"cyclonedx-cli", "validator", "CycloneDX CLI", "validator", "cyclonedx CLI", "validator",
)

// scrubLogLine replaces upstream tool names in one log line with the knoxctl aliases.
func scrubLogLine(s string) string { return logToolNames.Replace(s) }

// Engine log patterns that the page does not show as written: the Go listing
// failures, their advice, and the purl warnings for path-shaped entries.
var (
	goListFailed  = regexp.MustCompile(`go list -deps command has failed`)
	goAdvice      = regexp.MustCompile(`^\s*(\d\. |Ensure |Manually parsing go\.mod)`)
	goFallbackEnd = regexp.MustCompile(`Manually parsing go\.mod`)
	purlWarning   = regexp.MustCompile(`^\s*('?Invalid purl |\[\s*$|\]\s*$)`)
)

// logLine reads the text of a log event payload.
func logLine(data interface{}) string {
	switch d := data.(type) {
	case map[string]string:
		return d["line"]
	case map[string]interface{}:
		l, _ := d["line"].(string)
		return l
	}
	return ""
}

// setLogLine writes the text of a log event payload.
func setLogLine(data interface{}, line string) {
	switch d := data.(type) {
	case map[string]string:
		d["line"] = line
	case map[string]interface{}:
		d["line"] = line
	}
}

// scrubbedSend wraps the event sender for log events. Tool names are replaced
// with the knoxctl aliases. When the Go module listing fails, the per-module
// errors and their advice collapse into one warning that says the Go dependency
// graph is incomplete.
func scrubbedSend(send sendFn) sendFn {
	var mu sync.Mutex
	goFailures := 0
	rateLimitShown := false
	return func(event string, data interface{}) {
		mu.Lock()
		defer mu.Unlock()
		if event != "log" {
			send(event, data)
			return
		}
		line := logLine(data)
		switch {
		case strings.Contains(line, "Rate limit exceeded for REST API of github.com"):
			// Once per scan: say what to do, instead of repeating the upstream message.
			if !rateLimitShown {
				rateLimitShown = true
				setLogLine(data, "⚠ GitHub rate limit reached. Add a GitHub token under BOM Settings → Git Repository Access, then scan again.")
				send(event, data)
			}
			return
		case goListFailed.MatchString(line):
			goFailures++
			return
		case goFailures > 0 && goFallbackEnd.MatchString(line):
			line = fmt.Sprintf("⚠ Go module graph incomplete: the Go toolchain could not list %d module(s), so their dependencies were read from go.mod files. Install the Go version the project needs and rescan for the full graph.", goFailures)
			goFailures = 0
		case goFailures > 0 && goAdvice.MatchString(line):
			return
		case purlWarning.MatchString(line):
			return
		}
		setLogLine(data, scrubLogLine(line))
		send(event, data)
	}
}

// coverageFor computes the coverage summary and expresses source files relative
// to the scanned folder.
func coverageFor(bom []byte, root string) *bomgen.Coverage {
	cov := bomgen.ComputeCoverage(bom)
	bomgen.RelativeSourceFiles(cov, root)
	return cov
}
