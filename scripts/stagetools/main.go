// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

// Command stagetools downloads the external tools listed in pkg/tools/tools.yaml
// for one target platform, verifies each download against its sha256, and stages
// the binaries into pkg/tools/bins so they are embedded in the knoxctl binary.
// Builtin tools (imgscan) are built from source by the Makefile, not downloaded.
//
// Usage: go run ./scripts/stagetools -os linux -arch amd64
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/accuknox/accuknox-cli-v2/pkg/tools"
)

func main() {
	goos := flag.String("os", runtime.GOOS, "target OS (GOOS)")
	goarch := flag.String("arch", runtime.GOARCH, "target architecture (GOARCH)")
	bins := flag.String("bins", "pkg/tools/bins", "directory the binaries are staged into")
	cache := flag.String("cache", ".cache/tools", "download cache directory")
	flag.Parse()

	if err := run(*goos, *goarch, *bins, *cache); err != nil {
		fmt.Fprintln(os.Stderr, "stagetools:", err)
		os.Exit(1)
	}
}

func run(goos, goarch, binsDir, cacheDir string) error {
	cfg, err := tools.Load()
	if err != nil {
		return fmt.Errorf("reading tools.yaml: %w", err)
	}
	if err := os.MkdirAll(binsDir, 0o750); err != nil {
		return err
	}
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return err
	}
	// Remove the binaries staged by an earlier run, for any platform. Builtin
	// tools are left alone: the Makefile builds them after this step.
	for _, t := range cfg.Tools {
		if t.Builtin {
			continue
		}
		for _, names := range installNames(t) {
			for _, n := range names {
				_ = os.Remove(filepath.Join(binsDir, n))
			}
		}
	}
	for _, t := range cfg.Tools {
		if t.Builtin {
			fmt.Printf("skip %s: built from source\n", t.Name)
			continue
		}
		pc, installAs, err := t.ResolveForPlatform(goos, goarch)
		if err != nil {
			return fmt.Errorf("%s: %w (a release needs every tool for its platform)", t.Name, err)
		}
		if pc.SHA256 == "" {
			return fmt.Errorf("%s: no sha256 in tools.yaml for %s/%s", t.Name, goos, goarch)
		}
		archive, err := fetch(pc.Source, pc.SHA256, cacheDir)
		if err != nil {
			return fmt.Errorf("%s: %w", t.Name, err)
		}
		data, err := extract(pc.Source, archive, pc.Binary)
		if err != nil {
			return fmt.Errorf("%s: %w", t.Name, err)
		}
		dst := filepath.Join(binsDir, installAs)
		if err := os.WriteFile(dst, data, 0o755); err != nil { // #nosec G306 — executables
			return err
		}
		fmt.Printf("staged %s %s as %s (%d bytes)\n", t.Name, t.Version, installAs, len(data))
	}
	return nil
}

// installNames lists the file names a tool can be staged under, for every platform.
func installNames(t tools.Tool) [][]string {
	var out [][]string
	for _, plat := range t.Platforms {
		for _, pc := range plat {
			name := t.InstallAs
			if pc.InstallAs != "" {
				name = pc.InstallAs
			}
			out = append(out, []string{name, name + ".exe"})
		}
	}
	return out
}

// fetch returns the file at url, using the cache when it already matches the sha256.
func fetch(url, wantSHA, cacheDir string) ([]byte, error) {
	name := sha256Hex([]byte(url))[:16] + "-" + path.Base(url)
	cached := filepath.Join(cacheDir, name)
	if data, err := os.ReadFile(cached); err == nil && sha256Hex(data) == wantSHA { // #nosec G304 — cache path
		return data, nil
	}
	client := &http.Client{Timeout: 10 * time.Minute}
	resp, err := client.Get(url) // #nosec G107 — URLs come from tools.yaml
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	if got := sha256Hex(data); got != wantSHA {
		return nil, fmt.Errorf("sha256 mismatch for %s: got %s, want %s", url, got, wantSHA)
	}
	_ = os.WriteFile(cached, data, 0o600)
	return data, nil
}

// extract returns the binary from a downloaded file: from a .tar.gz or .zip
// archive it is the entry named binary (or the archive's base name without the
// extension); otherwise the file is the binary.
func extract(url string, archive []byte, binary string) ([]byte, error) {
	base := path.Base(url)
	switch {
	case strings.HasSuffix(base, ".tar.gz"):
		return fromTarGz(archive, pickName(binary, base))
	case strings.HasSuffix(base, ".zip"):
		return fromZip(archive, pickName(binary, base))
	}
	return archive, nil
}

// pickName returns the entry name to look for in an archive.
func pickName(binary, archiveName string) string {
	if binary != "" {
		return binary
	}
	return strings.TrimSuffix(strings.TrimSuffix(archiveName, ".tar.gz"), ".zip")
}

func fromTarGz(archive []byte, want string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeReg && path.Base(hdr.Name) == path.Base(want) {
			return io.ReadAll(tr)
		}
	}
	return nil, fmt.Errorf("%s not found in archive", want)
}

func fromZip(archive []byte, want string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	for _, f := range zr.File {
		if path.Base(f.Name) == path.Base(want) {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			data, err := io.ReadAll(rc)
			rc.Close()
			return data, err
		}
	}
	return nil, fmt.Errorf("%s not found in archive", want)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
