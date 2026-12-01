// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package scan

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"golang.org/x/telemetry/counter"
	"golang.org/x/vuln/internal/client"
	"golang.org/x/vuln/internal/govulncheck"
	"golang.org/x/vuln/internal/openvex"
	"golang.org/x/vuln/internal/sarif"
)

// RunGovulncheck performs main govulncheck functionality.
// On failure, the returned error wraps an exit code error (see scan.Cmd.Wait).
func RunGovulncheck(ctx context.Context, env []string, r io.Reader, stdout io.Writer, stderr io.Writer, args []string) error {
	cfg := &config{env: env}
	if err := parseFlags(cfg, stderr, args); err != nil {
		return err
	}

	client, err := client.NewClient(cfg.db, nil)
	if err != nil {
		return fmt.Errorf("creating client: %w", err)
	}

	prepareConfig(ctx, cfg, client)
	var handler govulncheck.Handler
	switch cfg.format {
	case formatJSON:
		handler = govulncheck.NewJSONHandler(stdout)
	case formatSarif:
		handler = sarif.NewHandler(stdout)
	case formatOpenVEX:
		handler = openvex.NewHandler(stdout)
	default:
		th := NewTextHandler(stdout)
		cfg.show.Update(th)
		handler = th
	}

	if err := handler.Config(&cfg.Config); err != nil {
		return err
	}

	if cfg.version {
		// If the -version flag is passed, exit before doing anything else. This is different than
		// passing -show which includes "version".
		return nil
	}

	incTelemetryFlagCounters(cfg)

	switch cfg.ScanMode {
	case govulncheck.ScanModeSource:
		dir := filepath.FromSlash(cfg.dir)
		err = runSource(ctx, handler, cfg, client, dir)
	case govulncheck.ScanModeBinary:
		err = runBinary(ctx, handler, cfg, client)
	case govulncheck.ScanModeExtract:
		return runExtract(cfg, stdout)
	case govulncheck.ScanModeQuery:
		err = runQuery(ctx, handler, cfg, client)
	case govulncheck.ScanModeConvert:
		err = govulncheck.HandleJSON(r, handler)
	}
	if err != nil {
		return err
	}
	return Flush(handler)
}

func prepareConfig(ctx context.Context, cfg *config, client *client.Client) {
	cfg.ProtocolVersion = govulncheck.ProtocolVersion
	cfg.DB = cfg.db
	if cfg.ScanMode == govulncheck.ScanModeSource && cfg.GoVersion == "" {
		const goverPrefix = "GOVERSION="
		for _, env := range cfg.env {
			if val := strings.TrimPrefix(env, goverPrefix); val != env {
				cfg.GoVersion = val
			}
		}
		if cfg.GoVersion == "" {
			if out, err := exec.Command("go", "env", "GOVERSION").Output(); err == nil {
				cfg.GoVersion = strings.TrimSpace(string(out))
			}
		}
	}
	if cfg.ScanMode == govulncheck.ScanModeSource {
		// Resolve the target platform so that package loading, vulnerability
		// applicability, and the reported metadata all describe the same target.
		// An explicitly configured GOOS/GOARCH takes precedence; otherwise the
		// Go toolchain defaults (normally the host platform) are used.
		cfg.GOOS, cfg.GOARCH = resolvePlatform(cfg)
	}
	if cfg.ScanMode == govulncheck.ScanModeBinary {
		// In binary mode the target platform is the one recorded in the binary's
		// build information. It has to be resolved before the Config message is
		// emitted so the reported metadata matches the analysis. A failure to
		// read the binary is left to runBinary to report in the normal path;
		// loadBinary caches the result so the file is parsed only once.
		if bin, err := cfg.loadBinary(); err == nil {
			cfg.GOOS, cfg.GOARCH = bin.GOOS, bin.GOARCH
		}
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		scannerVersion(cfg, bi)
	}
	if mod, err := client.LastModifiedTime(ctx); err == nil {
		cfg.DBLastModified = &mod
	}
}

// resolvePlatform determines the GOOS/GOARCH of the target program. Values
// explicitly set in the scan environment win; missing or empty values fall
// back to the Go toolchain defaults reported by "go env", which is the same
// toolchain that loads the packages, so the fallback is consistent with
// package loading.
func resolvePlatform(cfg *config) (goos, goarch string) {
	// An explicitly empty value is not a valid platform and is treated as
	// unset so that the toolchain default can take over.
	if v, ok := cfg.goEnvValue("GOOS"); ok && v != "" {
		goos = v
	}
	if v, ok := cfg.goEnvValue("GOARCH"); ok && v != "" {
		goarch = v
	}
	if goos != "" && goarch != "" {
		return goos, goarch
	}

	// Query the toolchain for the defaults. Passing the configured
	// environment makes "go env" observe the same explicit settings as package
	// loading instead of reading the host process environment.
	cmd := exec.Command("go", "env", "GOOS", "GOARCH")
	cmd.Env = cfg.env
	if out, err := cmd.Output(); err == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) == 2 {
			if goos == "" {
				goos = strings.TrimSpace(lines[0])
			}
			if goarch == "" {
				goarch = strings.TrimSpace(lines[1])
			}
		}
	}

	// As a last resort, use the host platform. This keeps the scan usable even
	// if the go toolchain cannot be invoked, and matches the pre-existing
	// behavior of relying on the host when no valid explicit platform is given.
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	return goos, goarch
}

// scannerVersion reconstructs the current version of
// this binary used from the build info.
func scannerVersion(cfg *config, bi *debug.BuildInfo) {
	if bi.Path != "" {
		cfg.ScannerName = strings.TrimSuffix(path.Base(bi.Path), ".test")
	}
	if bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		cfg.ScannerVersion = bi.Main.Version
		return
	}

	// TODO(https://go.dev/issue/29228): we need to manually construct the
	// version string when it is "(devel)" until #29228 is resolved.
	var revision, at string
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" {
			revision = s.Value
		}
		if s.Key == "vcs.time" {
			at = s.Value
		}
	}
	buf := strings.Builder{}
	buf.WriteString("v0.0.0")
	if revision != "" {
		buf.WriteString("-")
		buf.WriteString(revision[:12])
	}
	if at != "" {
		// commit time is of the form 2023-01-25T19:57:54Z
		p, err := time.Parse(time.RFC3339, at)
		if err == nil {
			buf.WriteString("-")
			buf.WriteString(p.Format("20060102150405"))
		}
	}
	cfg.ScannerVersion = buf.String()
}

func incTelemetryFlagCounters(cfg *config) {
	counter.Inc(fmt.Sprintf("govulncheck/mode:%s", cfg.ScanMode))
	counter.Inc(fmt.Sprintf("govulncheck/scan:%s", cfg.ScanLevel))
	counter.Inc(fmt.Sprintf("govulncheck/format:%s", cfg.format))

	if len(cfg.show) == 0 {
		counter.Inc("govulncheck/show:none")
	}
	for _, s := range cfg.show {
		counter.Inc(fmt.Sprintf("govulncheck/show:%s", s))
	}
}

func Flush(h govulncheck.Handler) error {
	if th, ok := h.(interface{ Flush() error }); ok {
		return th.Flush()
	}
	return nil
}
