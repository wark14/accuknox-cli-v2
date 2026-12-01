// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/accuknox/accuknox-cli-v2/pkg/bomgen"
	"github.com/accuknox/accuknox-cli-v2/pkg/sign"
)

// stackScan is the result of scanning one detected stack.
type stackScan struct {
	Stack bomgen.Stack
	// Tag names this BOM in file names and in combined output (a stack id, or a
	// project folder in project mode).
	Tag        string
	BOM        []byte
	Engine     string
	Attempts   []map[string]interface{}
	Validation map[string]interface{}
	Valid      bool
	LogPath    string
	FileName   string
	Stats      *bomgen.MergeStats
	Cached     bool
	// Detect lists the stacks and files this BOM covers, for its report. Nil means
	// the whole folder (the report then uses the folder detection).
	Detect []stackReport
}

// selectStacks returns the stacks to scan, in detection order. With no request,
// it returns the dominant stack. A requested id that was not detected is an error.
func selectStacks(dets []bomgen.Detection, requested []string) ([]bomgen.Stack, error) {
	if len(requested) == 0 {
		dom := dominantStack(dets)
		for _, d := range dets {
			if d.Stack.ID == dom {
				return []bomgen.Stack{d.Stack}, nil
			}
		}
		return nil, fmt.Errorf("no stack to scan")
	}
	want := map[string]bool{}
	for _, id := range requested {
		want[id] = true
	}
	var out []bomgen.Stack
	for _, d := range dets {
		if want[d.Stack.ID] {
			out = append(out, d.Stack)
			delete(want, d.Stack.ID)
		}
	}
	if len(want) > 0 {
		var missing []string
		for id := range want {
			missing = append(missing, id)
		}
		sort.Strings(missing)
		return nil, fmt.Errorf("not detected in this folder: %s", strings.Join(missing, ", "))
	}
	return out, nil
}

// stackFileName gives one stack's BOM its own file name, for example
// "app.cdx.json" becomes "app-npm.cdx.json".
func stackFileName(name, id string) string {
	if i := strings.Index(name, "."); i > 0 {
		return name[:i] + "-" + id + name[i:]
	}
	return name + "-" + id
}

// scanStack runs the auto or full path for one stack: cache, engines, enrichment,
// hash rule, validation. It emits progress and log events but not "complete".
func scanStack(ctx context.Context, req autoRequest, root string, dets []bomgen.Detection,
	stack bomgen.Stack, tag string, excludes []string, send sendFn, flush func()) (*stackScan, error) {
	var err error
	key := cacheKey(root, stack, req, dets)
	if bom, meta, hit := cacheLoad(key); hit {
		send("progress", progress(90, "Using stored result…"))
		flush()
		return &stackScan{
			Stack:      stack,
			BOM:        bom,
			Engine:     meta.Engine,
			Attempts:   meta.Attempts,
			Validation: meta.Validation,
			Valid:      validationPassed(meta.Validation),
			FileName:   meta.FileName,
			Stats:      meta.Merge,
			Cached:     true,
		}, nil
	}

	var (
		bom        []byte
		engineUsed string
		stats      *bomgen.MergeStats
		attempts   []map[string]interface{}
	)
	if req.Mode == "full" {
		bom, stats, attempts, err = runFull(ctx, stack, root, req.Format, excludes, req.InstallDeps, send, flush)
		engineUsed = "full"
	} else {
		bom, engineUsed, attempts, err = runAuto(ctx, stack, root, req.Format, excludes, req.InstallDeps, send, flush)
	}
	if err != nil {
		return nil, err
	}

	// Shared CERT-In values, with this BOM's own overrides on top.
	enrich := req.Enrich
	if o, ok := req.EnrichByTag[tag]; ok && tag != "" {
		enrich = bomgen.MergeEnrich(req.Enrich, o)
	}
	if enrich.HasAny() && req.Format == bomgen.FormatCycloneDX {
		bom = bomgen.EnrichCycloneDX(bom, enrich)
	}
	if req.Format == bomgen.FormatCycloneDX {
		bom = bomgen.NormaliseAuthors(bom, "AccuKnox")
		// Hash rule: keep only digests a lock file confirms.
		bom = bomgen.ApplyLockHashes(bom, bomgen.LockHashes(root, stack))
	}

	send("progress", progress(92, "Validating…"))
	flush()
	validation := validateOutput(ctx, bom, req.Format, send, flush)

	logPath := ""
	if !validation["valid"].(bool) && !validation["skipped"].(bool) {
		logPath, err = writeValidationLog(key, validation)
		if err != nil {
			send("log", map[string]interface{}{"line": "⚠ could not write validation log: " + err.Error()})
		}
	}
	valid := validationPassed(validation)
	fileName := outputFileName(root, req.Format, valid)
	meta := cacheMeta{Engine: engineUsed, Validation: validation, FileName: fileName, Attempts: attempts}
	if stats != nil {
		meta.Merge = stats
	}
	if err := cacheStore(key, bom, meta); err != nil {
		send("log", map[string]interface{}{"line": "⚠ could not store result for reuse: " + err.Error()})
	}
	return &stackScan{
		Stack: stack, BOM: bom, Engine: engineUsed, Attempts: attempts, Validation: validation,
		Valid: valid, LogPath: logPath, FileName: fileName, Stats: stats,
	}, nil
}

// scanPayload is the complete payload for one BOM.
func scanPayload(sc *stackScan, root string, sr signReq, bs *sign.BatchSigner) map[string]interface{} {
	p := buildCompleteBatch(bomgen.CountComponents(sc.BOM), sc.BOM, sr, bs)
	p["coverage"] = coverageFor(sc.BOM, root)
	p["cached"] = sc.Cached
	p["engine"] = sc.Engine
	p["attempts"] = sc.Attempts
	p["validation"] = sc.Validation
	p["fileName"] = sc.FileName
	p["validationLog"] = sc.LogPath
	p["valid"] = sc.Valid
	p["stack"] = map[string]interface{}{"id": sc.Stack.ID, "label": sc.Stack.Label}
	if sc.Stats != nil {
		p["merge"] = sc.Stats
	}
	if sc.Detect != nil {
		p["detect"] = map[string]interface{}{"stacks": sc.Detect}
	}
	return p
}

// reportStacks describes the detected stacks of one project for its report.
func reportStacks(dets []bomgen.Detection, scanned map[string]bool) []stackReport {
	out := make([]stackReport, 0, len(dets))
	for _, d := range dets {
		out = append(out, stackReport{
			ID:         d.Stack.ID,
			Label:      d.Stack.Label,
			Engine:     d.Stack.Engine,
			Files:      d.Files,
			Lockfile:   d.Lockfile,
			HashSource: d.Stack.HashSource,
			Dominant:   scanned[d.Stack.ID],
		})
	}
	return out
}

// sendSeparate sends one complete payload that carries a BOM per stack. The top
// level repeats the first BOM, so older readers keep working.
func sendSeparate(send sendFn, flush func(), root string, req autoRequest, scans []*stackScan) {
	parent := filepath.Base(root)
	bs := batchSignerFor(req.signReq, len(scans))
	boms := make([]map[string]interface{}, 0, len(scans))
	for _, sc := range scans {
		tag := sc.Tag
		if tag == "" {
			tag = sc.Stack.ID
		}
		sc.FileName = filepath.Base(root) + "-" + tag + bomExt(req.Format)
		// Name = parent folder + provenance, so separate SBOMs never share a name.
		sc.BOM = bomgen.NameBOM(sc.BOM, parent+"-"+tag, "Technology: "+sc.Stack.Label)
		boms = append(boms, scanPayload(sc, root, req.signReq, bs))
	}
	// Copy the first BOM's fields: the top level must not hold a reference to
	// itself, or the JSON encoder fails and the client gets an empty result.
	payload := make(map[string]interface{}, len(boms[0])+3)
	for k, v := range boms[0] {
		payload[k] = v
	}
	payload["layout"] = "separate"
	payload["boms"] = boms
	if bs != nil {
		payload["batchPubKey"] = string(bs.PubPEM)
	}
	send("complete", payload)
	flush()
}

// sendCombined merges the stacks into one BOM. Each stack's components carry its
// id as their source label. The merged BOM is validated and sent as one result.
func sendCombined(ctx context.Context, send sendFn, flush func(), root string, req autoRequest, scans []*stackScan) {
	docs := make([]bomgen.LabeledDoc, 0, len(scans))
	ids := make([]string, 0, len(scans))
	for _, sc := range scans {
		tag := sc.Tag
		if tag == "" {
			tag = sc.Stack.ID
		}
		docs = append(docs, bomgen.LabeledDoc{Label: tag, Data: sc.BOM})
		ids = append(ids, tag)
	}
	send("progress", progress(75, "Merging stacks…"))
	flush()
	var (
		merged []byte
		stats  bomgen.MergeStats
		err    error
	)
	if req.Format == bomgen.FormatSPDX {
		merged, stats, err = bomgen.MergeSPDX(docs)
	} else {
		merged, stats, err = bomgen.MergeCycloneDX(docs)
	}
	if err != nil {
		send("error", errMsg(fmt.Errorf("merge failed: %w", err)))
		flush()
		return
	}
	send("progress", progress(92, "Validating…"))
	flush()
	validation := validateOutput(ctx, merged, req.Format, send, flush)
	valid := validationPassed(validation)
	logPath := ""
	if !valid {
		sum := sha256.Sum256([]byte(root + "|" + strings.Join(ids, ",") + "|" + req.Format))
		logPath, err = writeValidationLog("combined-"+hex.EncodeToString(sum[:8]), validation)
		if err != nil {
			send("log", map[string]interface{}{"line": "⚠ could not write validation log: " + err.Error()})
		}
	}
	merged = bomgen.NameBOM(merged, filepath.Base(root), "Includes: "+strings.Join(ids, ", "))
	payload := buildComplete(bomgen.CountComponents(merged), merged, req.signReq)
	payload["coverage"] = coverageFor(merged, root)
	payload["detect"] = map[string]interface{}{"stacks": mergeReportStacks(scans)}
	payload["cached"] = false
	payload["engine"] = "combined"
	payload["attempts"] = []map[string]interface{}{}
	payload["validation"] = validation
	payload["fileName"] = filepath.Base(root) + bomExt(req.Format)
	payload["validationLog"] = logPath
	payload["valid"] = valid
	payload["merge"] = stats
	payload["layout"] = "combined"
	payload["stacks"] = ids
	send("complete", payload)
	flush()
}

// projectReport describes one project for the picker.
type projectReport struct {
	Path   string   `json:"path"`
	MainID string   `json:"mainId"`
	Main   string   `json:"main"`
	Files  int      `json:"files"`
	Stacks []string `json:"stacks"`
}

// projectReports lists the projects under root with their main stack.
func projectReports(root string) ([]projectReport, error) {
	projects, err := bomgen.DetectProjects(root)
	if err != nil {
		return nil, err
	}
	out := make([]projectReport, 0, len(projects))
	for _, pj := range projects {
		r := projectReport{Path: pj.Path}
		for _, d := range pj.Stacks {
			r.Stacks = append(r.Stacks, d.Stack.ID)
			r.Files += len(d.Files)
		}
		if main := pj.MainStack(); main != nil {
			r.MainID, r.Main = main.Stack.ID, main.Stack.Label
		}
		out = append(out, r)
	}
	return out, nil
}

// runProjects scans the requested projects, each with its own main stack.
func runProjects(ctx context.Context, req autoRequest, root string, send sendFn, flush func()) {
	projects, err := bomgen.DetectProjects(root)
	if err != nil {
		send("error", errMsg(err))
		flush()
		return
	}
	byPath := map[string]bomgen.Project{}
	for _, pj := range projects {
		byPath[pj.Path] = pj
	}
	var chosen []bomgen.Project
	for _, p := range req.Projects {
		pj, ok := byPath[p]
		if !ok {
			send("error", errMsg(fmt.Errorf("project not detected in this folder: %s", p)))
			flush()
			return
		}
		chosen = append(chosen, pj)
	}
	if len(chosen) > 1 && req.Layout != "combined" && req.Layout != "separate" {
		send("error", errMsg(fmt.Errorf("more than one project is selected: choose combined or separate")))
		flush()
		return
	}
	excludes := splitList(req.Exclude)
	scans := make([]*stackScan, 0, len(chosen))
	for i, pj := range chosen {
		main := pj.MainStack()
		if main == nil {
			continue
		}
		projRoot := root
		if pj.Path != "." {
			projRoot = filepath.Join(root, pj.Path)
		}
		send("progress", progress(10+80*i/len(chosen), "Scanning "+pj.Path+"…"))
		flush()
		st := main.Stack
		st.Label = pj.Path + " · " + st.Label
		sc, err := scanStack(ctx, req, projRoot, pj.Stacks, st, projectTag(pj.Path), excludes, send, flush)
		if err != nil {
			send("error", errMsg(fmt.Errorf("%s: %w", pj.Path, err)))
			flush()
			return
		}
		// File names use the scanned folder, so they carry the root name; the tag
		// adds the project.
		sc.FileName = outputFileName(root, req.Format, sc.Valid)
		sc.Tag = projectTag(pj.Path)
		sc.Detect = reportStacks(pj.Stacks, map[string]bool{main.Stack.ID: true})
		scans = append(scans, sc)
	}
	if len(scans) == 0 {
		send("error", errMsg(fmt.Errorf("none of the selected projects has a stack to scan")))
		flush()
		return
	}
	switch {
	case len(scans) == 1:
		send("complete", scanPayload(scans[0], root, req.signReq, nil))
	case req.Layout == "separate":
		sendSeparate(send, flush, root, req, scans)
	default:
		sendCombined(ctx, send, flush, root, req, scans)
	}
}

// projectTag turns a project path into a file-name tag. The root project is "root".
func projectTag(path string) string {
	if path == "." {
		return "root"
	}
	return path
}

// bomExt is the file extension for an output format.
func bomExt(format string) string {
	if format == bomgen.FormatSPDX {
		return ".spdx.json"
	}
	return ".cdx.json"
}

// batchSignerFor returns the key for a batch of several SBOMs, so they all verify
// with one public key. It is nil for one SBOM, or when signing is off.
func batchSignerFor(sr signReq, n int) *sign.BatchSigner {
	if !sr.SignEnabled || !sr.SignGenerateKey || n < 2 {
		return nil
	}
	bs, err := sign.NewBatchSigner()
	if err != nil {
		return nil
	}
	return bs
}

// mergeReportStacks joins the stacks of several scans for one report. A stack
// that appears in several scans is listed once and marked scanned.
func mergeReportStacks(scans []*stackScan) []stackReport {
	seen := map[string]int{}
	var out []stackReport
	for _, sc := range scans {
		for _, r := range sc.Detect {
			key := r.ID + "|" + strings.Join(r.Files, ",")
			if i, ok := seen[key]; ok {
				out[i].Dominant = out[i].Dominant || r.Dominant
				continue
			}
			seen[key] = len(out)
			out = append(out, r)
		}
	}
	return out
}
