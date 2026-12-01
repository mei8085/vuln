// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"context"
	"path"
	"testing"

	"golang.org/x/tools/go/packages/packagestest"
	"golang.org/x/vuln/internal/client"
	"golang.org/x/vuln/internal/govulncheck"
	"golang.org/x/vuln/internal/osv"
	"golang.org/x/vuln/internal/test"
)

// platformClient returns an in-memory client with two vulnerabilities in the
// same package: one only affecting windows/arm64 and one only affecting
// linux/amd64.
func platformClient(t *testing.T) *client.Client {
	t.Helper()
	c, err := client.NewInMemoryClient([]*osv.Entry{
		{
			ID: "WINDOWS-ARM64",
			Affected: []osv.Affected{{
				Module: osv.Module{Path: "golang.org/vmod"},
				Ranges: []osv.Range{{Type: osv.RangeTypeSemver, Events: []osv.RangeEvent{{Introduced: "1.0.0"}}}},
				EcosystemSpecific: osv.EcosystemSpecific{Packages: []osv.Package{{
					Path:   "golang.org/vmod/vuln",
					GOOS:   []string{"windows"},
					GOARCH: []string{"arm64"},
				}}},
			}},
		},
		{
			ID: "LINUX-AMD64",
			Affected: []osv.Affected{{
				Module: osv.Module{Path: "golang.org/vmod"},
				Ranges: []osv.Range{{Type: osv.RangeTypeSemver, Events: []osv.RangeEvent{{Introduced: "1.0.0"}}}},
				EcosystemSpecific: osv.EcosystemSpecific{Packages: []osv.Package{{
					Path:   "golang.org/vmod/vuln",
					GOOS:   []string{"linux"},
					GOARCH: []string{"amd64"},
				}}},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func exportPlatformModule(t *testing.T) *packagestest.Exported {
	return packagestest.Export(t, packagestest.Modules, []packagestest.Module{
		{
			Name: "golang.org/entry",
			Files: map[string]interface{}{
				"x/x.go": `
				package x

				import "golang.org/vmod/vuln"

				func X() {
					vuln.V1()
				}`,
			},
		},
		{
			Name: "golang.org/vmod@v1.2.3",
			Files: map[string]interface{}{"vuln/vuln.go": `
				package vuln

				func V1() {}
			`},
		},
	})
}

// TestSourcePlatformFiltering checks that the target platform recorded on the
// package graph drives vulnerability applicability in source mode, so that
// platform-specific vulnerabilities for other targets are not reported.
func TestSourcePlatformFiltering(t *testing.T) {
	e := exportPlatformModule(t)
	defer e.Cleanup()
	c := platformClient(t)

	for _, tc := range []struct {
		name     string
		goos     string
		goarch   string
		wantOSVs map[string]bool
	}{
		{
			name:     "windows/arm64 keeps only windows arm64 vuln",
			goos:     "windows",
			goarch:   "arm64",
			wantOSVs: map[string]bool{"WINDOWS-ARM64": true},
		},
		{
			name:     "linux/amd64 keeps only linux amd64 vuln",
			goos:     "linux",
			goarch:   "amd64",
			wantOSVs: map[string]bool{"LINUX-AMD64": true},
		},
		{
			name:     "darwin/amd64 keeps neither platform-specific vuln",
			goos:     "darwin",
			goarch:   "amd64",
			wantOSVs: map[string]bool{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			graph := NewPackageGraph("go1.18")
			graph.GOOS = tc.goos
			graph.GOARCH = tc.goarch
			if err := graph.LoadPackagesAndMods(e.Config, nil, []string{path.Join(e.Temp(), "entry/x")}, true); err != nil {
				t.Fatal(err)
			}

			cfg := &govulncheck.Config{ScanLevel: govulncheck.ScanLevelSymbol}
			result, err := source(context.Background(), test.NewMockHandler(), cfg, c, graph)
			if err != nil {
				t.Fatal(err)
			}

			got := map[string]bool{}
			for _, v := range result.Vulns {
				got[v.OSV.ID] = true
			}
			if len(got) != len(tc.wantOSVs) {
				t.Errorf("got vulns %v, want %v", got, tc.wantOSVs)
			}
			for id := range tc.wantOSVs {
				if !got[id] {
					t.Errorf("missing expected vuln %q; got %v", id, got)
				}
			}
		})
	}
}

// TestSourcePlatformFilteringAcrossLevels ensures module, package, and symbol
// scan levels all apply the same platform filter, so a vulnerability relevant
// to the target is not dropped (or one for another target kept) merely because
// of the chosen scan level.
func TestSourcePlatformFilteringAcrossLevels(t *testing.T) {
	e := exportPlatformModule(t)
	defer e.Cleanup()
	c := platformClient(t)

	for _, level := range []govulncheck.ScanLevel{
		govulncheck.ScanLevelModule,
		govulncheck.ScanLevelPackage,
		govulncheck.ScanLevelSymbol,
	} {
		t.Run(string(level), func(t *testing.T) {
			graph := NewPackageGraph("go1.18")
			graph.GOOS = "linux"
			graph.GOARCH = "amd64"
			if err := graph.LoadPackagesAndMods(e.Config, nil, []string{path.Join(e.Temp(), "entry/x")}, level.WantSymbols()); err != nil {
				t.Fatal(err)
			}

			handler := test.NewMockHandler()
			cfg := &govulncheck.Config{ScanLevel: level}
			if err := Source(context.Background(), handler, cfg, c, graph); err != nil {
				t.Fatal(err)
			}

			// Only the linux/amd64 vulnerability may produce findings.
			seen := map[string]bool{}
			for _, f := range handler.FindingMessages {
				seen[f.OSV] = true
			}
			if seen["WINDOWS-ARM64"] {
				t.Errorf("scan level %s reported windows/arm64-only vulnerability for a linux/amd64 target", level)
			}
			if !seen["LINUX-AMD64"] {
				t.Errorf("scan level %s dropped the linux/amd64 vulnerability that affects the target", level)
			}
		})
	}
}
