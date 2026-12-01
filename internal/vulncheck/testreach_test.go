// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"context"
	"path"
	"slices"
	"testing"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/packages/packagestest"
	"golang.org/x/vuln/internal/client"
	"golang.org/x/vuln/internal/govulncheck"
	"golang.org/x/vuln/internal/osv"
	"golang.org/x/vuln/internal/test"
)

// testOnlyClient returns an in-memory vulnerability database for the
// test-reachability fixtures: GTB affects golang.org/treach.VulnBoth
// and GTT affects golang.org/ttest.{VulnInternal,VulnExternal}.
func testOnlyClient(t *testing.T) *client.Client {
	t.Helper()
	c, err := client.NewInMemoryClient([]*osv.Entry{
		{
			ID: "GTB",
			Affected: []osv.Affected{{
				Module: osv.Module{Path: "golang.org/treach"},
				Ranges: []osv.Range{{Type: osv.RangeTypeSemver, Events: []osv.RangeEvent{{Introduced: "1.0.0"}}}},
				EcosystemSpecific: osv.EcosystemSpecific{Packages: []osv.Package{{
					Path:    "golang.org/treach",
					Symbols: []string{"VulnBoth"},
				}}},
			}},
		},
		{
			ID: "GTT",
			Affected: []osv.Affected{{
				Module: osv.Module{Path: "golang.org/ttest"},
				Ranges: []osv.Range{{Type: osv.RangeTypeSemver, Events: []osv.RangeEvent{{Introduced: "1.0.0"}}}},
				EcosystemSpecific: osv.EcosystemSpecific{Packages: []osv.Package{{
					Path:    "golang.org/ttest",
					Symbols: []string{"VulnInternal", "VulnExternal"},
				}}},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestTestOnlyReachability exercises the end-to-end source analysis with
// test files loaded (-test semantics).
//
//   - VulnBoth is called by the exported production entry app.Production
//     and also by test code, so it is reachable from production and must
//     not be classified test-only.
//   - VulnInternal is called only by an internal test file
//     (package app, app_internal_test.go). The vulnerable module
//     golang.org/ttest is imported only by test variants, which also
//     verifies that test variants survive in the package graph.
//   - VulnExternal is called only by an external test package
//     (package app_test).
func TestTestOnlyReachability(t *testing.T) {
	e := packagestest.Export(t, packagestest.Modules, []packagestest.Module{
		{
			Name: "golang.org/entry",
			Files: map[string]interface{}{
				"app/app.go": `
			package app

			import "golang.org/treach"

			// Production is an exported entry point of the library package.
			func Production() {
				treach.VulnBoth()
			}
			`,
				"app/app_internal_test.go": `
			package app

			import (
				"testing"

				"golang.org/treach"
				"golang.org/ttest"
			)

			func TestInternalOnly(t *testing.T) {
				ttest.VulnInternal()
			}

			func TestBothInInternalTest(t *testing.T) {
				treach.VulnBoth()
			}
			`,
				"app/app_external_test.go": `
			package app_test

			import (
				"testing"

				"golang.org/entry/app"
				"golang.org/ttest"
			)

			func TestExternalOnly(t *testing.T) {
				ttest.VulnExternal()
			}

			func TestProductionFromExternalTest(t *testing.T) {
				app.Production()
			}
			`,
			},
		},
		{
			Name: "golang.org/treach@v1.0.0",
			Files: map[string]interface{}{
				"treach.go": `
			package treach

			func VulnBoth() {}
			`,
			},
		},
		{
			Name: "golang.org/ttest@v1.0.0",
			Files: map[string]interface{}{
				"ttest.go": `
			package ttest

			func VulnInternal() {}
			func VulnExternal() {}
			`,
			},
		},
	})
	defer e.Cleanup()

	// packagestest defaults Config.Tests to true; set it explicitly to
	// document that this test exercises the -test path.
	e.Config.Tests = true
	graph := NewPackageGraph("go1.18")
	if err := graph.LoadPackagesAndMods(e.Config, nil, []string{path.Join(e.Temp(), "entry/app")}, true); err != nil {
		t.Fatal(err)
	}

	// The internal test variant shares PkgPath with app but has a
	// distinct ID and must be retained as a top-level package.
	if !slices.ContainsFunc(graph.TopPkgs(), func(p *packages.Package) bool {
		return p.PkgPath == "golang.org/entry/app" && p.ID != p.PkgPath
	}) {
		var ids []string
		for _, p := range graph.TopPkgs() {
			ids = append(ids, p.ID)
		}
		t.Fatalf("top packages %v do not include the internal test variant of app", ids)
	}

	// golang.org/ttest is imported only by test files; it must still be
	// part of the module graph so its vulnerabilities are fetched.
	if !slices.ContainsFunc(graph.Modules(), func(m *packages.Module) bool {
		return m.Path == "golang.org/ttest"
	}) {
		t.Errorf("module golang.org/ttest, imported only by test files, is missing from the graph")
	}

	c := testOnlyClient(t)
	cfg := &govulncheck.Config{ScanLevel: govulncheck.ScanLevelSymbol}
	result, err := source(context.Background(), test.NewMockHandler(), cfg, c, graph)
	if err != nil {
		t.Fatal(err)
	}

	bySymbol := make(map[string]*Vuln)
	for _, v := range result.Vulns {
		bySymbol[v.Symbol] = v
	}
	wantTestOnly := map[string]bool{
		"VulnBoth":     false, // reached from production app.Production
		"VulnInternal": true,  // only from the internal test
		"VulnExternal": true,  // only from the external test package
	}
	for symbol, want := range wantTestOnly {
		v := bySymbol[symbol]
		if v == nil {
			t.Errorf("expected vulnerability for symbol %q; got %d vulns: %+v", symbol, len(result.Vulns), result.Vulns)
			continue
		}
		if v.TestOnly != want {
			t.Errorf("%s: TestOnly = %v, want %v", symbol, v.TestOnly, want)
		}
	}

	// Entry functions must carry the test/production distinction used
	// by the classification.
	var sawProdEntry, sawTestEntry bool
	for _, e := range result.EntryFunctions {
		if e.Name == "Production" && !e.IsTestEntry() {
			sawProdEntry = true
		}
		if (e.Name == "TestInternalOnly" || e.Name == "TestExternalOnly") && e.IsTestEntry() {
			sawTestEntry = true
		}
	}
	if !sawProdEntry {
		t.Errorf("production entry app.Production not found among %d entries", len(result.EntryFunctions))
	}
	if !sawTestEntry {
		t.Errorf("test entries not recognized among %d entries", len(result.EntryFunctions))
	}

	// The full emission path must carry the classification onto JSON
	// findings, independently of the representative display stacks.
	h := test.NewMockHandler()
	if err := Source(context.Background(), h, cfg, c, graph); err != nil {
		t.Fatal(err)
	}
	callFindings := make(map[string]*govulncheck.Finding)
	for _, f := range h.FindingMessages {
		if len(f.Trace) > 0 && f.Trace[0].Function != "" {
			callFindings[f.Trace[0].Function] = f
		}
	}
	for symbol, want := range wantTestOnly {
		f := callFindings[symbol]
		if f == nil {
			t.Errorf("no call finding emitted for %s", symbol)
			continue
		}
		if f.TestOnly != want {
			t.Errorf("finding %s: TestOnly = %v, want %v", symbol, f.TestOnly, want)
		}
	}
}

// TestTestOnlyReachabilityDisabled checks that without loading tests
// the same fixture yields no test-only classification and the
// test-only module is not analyzed.
func TestTestOnlyReachabilityDisabled(t *testing.T) {
	e := packagestest.Export(t, packagestest.Modules, []packagestest.Module{
		{
			Name: "golang.org/entry",
			Files: map[string]interface{}{
				"app/app.go": `
			package app

			import "golang.org/treach"

			func Production() {
				treach.VulnBoth()
			}
			`,
				"app/app_test.go": `
			package app

			import (
				"testing"

				"golang.org/ttest"
			)

			func TestOnly(t *testing.T) {
				ttest.VulnInternal()
			}
			`,
			},
		},
		{
			Name: "golang.org/treach@v1.0.0",
			Files: map[string]interface{}{"treach.go": `
			package treach

			func VulnBoth() {}
			`},
		},
		{
			Name: "golang.org/ttest@v1.0.0",
			Files: map[string]interface{}{"ttest.go": `
			package ttest

			func VulnInternal() {}
			`},
		},
	})
	defer e.Cleanup()

	// Explicitly disable test loading; packagestest defaults to true.
	e.Config.Tests = false
	graph := NewPackageGraph("go1.18")
	if err := graph.LoadPackagesAndMods(e.Config, nil, []string{path.Join(e.Temp(), "entry/app")}, true); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(graph.Modules(), func(m *packages.Module) bool {
		return m.Path == "golang.org/ttest"
	}) {
		t.Errorf("module golang.org/ttest imported only by tests must not be in the graph when Tests is false")
	}

	c := testOnlyClient(t)
	cfg := &govulncheck.Config{ScanLevel: govulncheck.ScanLevelSymbol}
	result, err := source(context.Background(), test.NewMockHandler(), cfg, c, graph)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range result.Vulns {
		if v.TestOnly {
			t.Errorf("symbol %s must not be test-only when test code is not scanned", v.Symbol)
		}
		if v.Symbol == "VulnInternal" {
			t.Errorf("test-only symbol VulnInternal must not be detected without -test")
		}
	}
}
