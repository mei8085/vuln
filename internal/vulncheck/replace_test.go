// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"golang.org/x/tools/go/packages"
	"golang.org/x/vuln/internal/buildinfo"
	"golang.org/x/vuln/internal/client"
	"golang.org/x/vuln/internal/govulncheck"
	"golang.org/x/vuln/internal/osv"
	"golang.org/x/vuln/internal/test"
)

// origAdvisory is an advisory keyed to the original module. There is
// deliberately no advisory for the replacement module example.mod/fork, so
// any attribution to the fork is evidence of incorrect handling.
func origAdvisory() *osv.Entry {
	return &osv.Entry{
		ID: "ORIG",
		Affected: []osv.Affected{{
			Module: osv.Module{Path: "example.mod/orig"},
			// The replacement is built at v0.9.0, which falls inside
			// this range; the fixed version is v1.2.3.
			Ranges: []osv.Range{{
				Type: osv.RangeTypeSemver,
				Events: []osv.RangeEvent{
					{Introduced: "0"},
					{Fixed: "1.2.3"},
				},
			}},
			EcosystemSpecific: osv.EcosystemSpecific{Packages: []osv.Package{{
				Path:    "example.mod/orig/p",
				Symbols: []string{"Vuln"},
			}}},
		}},
	}
}

// newReplaceTestClient returns a client whose database only contains
// advisories for the original module example.mod/orig.
func newReplaceTestClient(t *testing.T) *client.Client {
	t.Helper()
	c, err := client.NewInMemoryClient([]*osv.Entry{origAdvisory()})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// replacedModules describes a program where example.mod/orig is built
// from a different module (example.mod/fork) through a replace directive.
func replacedModules() []*packages.Module {
	return []*packages.Module{
		{Path: "golang.org/entry", Version: "v0.1.0"},
		{
			Path:    "example.mod/orig",
			Version: "v1.0.0",
			Replace: &packages.Module{
				Path:    "example.mod/fork",
				Version: "v0.9.0",
			},
		},
	}
}

// TestBinaryReplacedModuleIdentity verifies that a binary built with a
// cross-module replace directive still attributes vulnerabilities to the
// original module, using the replacement version for range checks and the
// original fixed version, while the SBOM keeps a single, traceable identity.
func TestBinaryReplacedModuleIdentity(t *testing.T) {
	bin := &Bin{
		Modules:   replacedModules(),
		GoVersion: "go1.20",
		GOOS:      "linux",
		GOARCH:    "amd64",
		PkgSymbols: []buildinfo.Symbol{
			{Pkg: "golang.org/entry", Name: "main"},
			// Symbols keep the original import path even though the code came
			// from the replacement module.
			{Pkg: "example.mod/orig/p", Name: "Vuln"},
		},
	}

	handler := test.NewMockHandler()
	cfg := &govulncheck.Config{ScanLevel: "symbol"}
	res, err := binary(context.Background(), handler, bin, cfg, newReplaceTestClient(t))
	if err != nil {
		t.Fatalf("binary failed: %s", err)
	}

	// The original module's advisory must not be missed and must not be
	// attributed to the replacement module.
	if len(res.Vulns) != 1 {
		t.Fatalf("want exactly 1 vulnerability, got %d: %+v", len(res.Vulns), res.Vulns)
	}
	v := res.Vulns[0]
	if v.OSV.ID != "ORIG" {
		t.Errorf("vulnerability id = %q, want ORIG", v.OSV.ID)
	}
	if v.Package == nil || v.Package.PkgPath != "example.mod/orig/p" {
		t.Errorf("vulnerable package = %+v, want example.mod/orig/p", v.Package)
	}

	// Every finding must carry the original module path, the replacement
	// version (the code actually built), and the original fixed version.
	for _, f := range handler.FindingMessages {
		if f.OSV != "ORIG" {
			continue
		}
		if f.FixedVersion != "v1.2.3" {
			t.Errorf("fixed version = %q, want v1.2.3 (from the original module advisory)", f.FixedVersion)
		}
		for _, frame := range f.Trace {
			if frame.Module != "example.mod/orig" {
				t.Errorf("frame module = %q, want example.mod/orig (original path must be preserved)", frame.Module)
			}
			if frame.Version != "v0.9.0" {
				t.Errorf("frame version = %q, want v0.9.0 (replacement version actually built)", frame.Version)
			}
		}
	}

	// The SBOM must list the original module exactly once, at the
	// replacement version; the replacement path must not appear as a
	// separate dependency.
	var sbomMods []govulncheck.Module
	for _, m := range handler.SBOMMessages[0].Modules {
		sbomMods = append(sbomMods, *m)
	}
	wantMods := []govulncheck.Module{
		{Path: "example.mod/orig", Version: "v0.9.0"},
		{Path: "golang.org/entry", Version: "v0.1.0"},
		{Path: "stdlib", Version: "go1.20"},
	}
	less := func(a, b govulncheck.Module) bool { return a.Path < b.Path }
	if diff := cmp.Diff(wantMods, sbomMods, cmpopts.SortSlices(less)); diff != "" {
		t.Errorf("SBOM modules mismatch (-want, +got):\n%s", diff)
	}
	for _, m := range sbomMods {
		if m.Path == "example.mod/fork" {
			t.Errorf("replacement module example.mod/fork must not be listed as a separate dependency")
		}
	}
}

// TestSourceGraphReplacedModuleIdentity verifies the source-mode SBOM and
// module graph apply the same identity rule as binary mode.
func TestSourceGraphReplacedModuleIdentity(t *testing.T) {
	graph := NewPackageGraph("go1.20")
	graph.AddModules(replacedModules()...)

	// The replacement must not be registered as an independent module: the
	// graph keys modules by their original paths.
	if _, ok := graph.modules["example.mod/fork"]; ok {
		t.Errorf("replacement module was registered as a separate graph module")
	}
	if mod := graph.GetModule("example.mod/orig"); mod.Replace == nil || mod.Replace.Path != "example.mod/fork" {
		t.Errorf("original module lost its replace pointer: %+v", mod)
	}

	sbom := graph.SBOM()
	var found bool
	for _, m := range sbom.Modules {
		if m.Path == "example.mod/fork" {
			t.Errorf("source SBOM must not list the replacement module separately")
		}
		if m.Path == "example.mod/orig" {
			found = true
			if m.Version != "v0.9.0" {
				t.Errorf("source SBOM version = %q, want v0.9.0 (replacement version)", m.Version)
			}
		}
	}
	if !found {
		t.Errorf("source SBOM is missing the original module example.mod/orig: %+v", sbom.Modules)
	}
}

// TestFrameHelpersReplacedModule verifies findings frames preserve the
// original module and package identities while reporting the version of
// the replacement code.
func TestFrameHelpersReplacedModule(t *testing.T) {
	mod := &packages.Module{
		Path:    "example.mod/orig",
		Version: "v1.0.0",
		Replace: &packages.Module{Path: "example.mod/fork", Version: "v0.9.0"},
	}
	pkg := &packages.Package{
		PkgPath: "example.mod/orig/p",
		Module:  mod,
	}

	gotPkg := frameFromPackage(pkg)
	wantPkg := &govulncheck.Frame{
		Module:  "example.mod/orig",
		Version: "v0.9.0",
		Package: "example.mod/orig/p",
	}
	if diff := cmp.Diff(wantPkg, gotPkg); diff != "" {
		t.Errorf("frameFromPackage mismatch (-want, +got):\n%s", diff)
	}

	gotMod := frameFromModule(mod)
	wantMod := &govulncheck.Frame{
		Module:  "example.mod/orig",
		Version: "v0.9.0",
	}
	if diff := cmp.Diff(wantMod, gotMod); diff != "" {
		t.Errorf("frameFromModule mismatch (-want, +got):\n%s", diff)
	}
}

// TestAffectingVulnsReplacedModuleVersion verifies affected ranges are
// evaluated against the replacement version, not the (stale) required
// version recorded on the original module.
func TestAffectingVulnsReplacedModuleVersion(t *testing.T) {
	mv := []*ModVulns{{
		Module: replacedModules()[1],
		Vulns:  []*osv.Entry{origAdvisory()},
	}}

	// The required v1.0.0 would look unaffected only if the code mistakenly
	// treated the fix as already applied; the built replacement v0.9.0 is
	// inside the affected range [0, v1.2.3).
	aff := affectingVulnerabilities(mv, "linux", "amd64")
	if len(aff) != 1 || len(aff[0].Vulns) != 1 {
		t.Fatalf("replacement version not evaluated against affected ranges: %+v", aff)
	}
}

// TestFetchReplacedModuleQueriesOriginalPath verifies the database is
// queried by the original module path, so a replacement to an unpublished
// local directory cannot cause the original advisories to be missed.
func TestFetchReplacedModuleQueriesOriginalPath(t *testing.T) {
	mods := []*packages.Module{{
		Path:    "example.mod/orig",
		Version: "v1.0.0",
		Replace: &packages.Module{Path: "../local/fork", Version: "v0.9.0"},
	}}

	got, err := FetchVulnerabilities(context.Background(), newReplaceTestClient(t), mods)
	if err != nil {
		t.Fatalf("FetchVulnerabilities failed: %s", err)
	}
	if len(got) != 1 || got[0].Vulns[0].ID != "ORIG" {
		t.Fatalf("original module advisory missed under local replace: %+v", got)
	}
	if got[0].Module.Path != "example.mod/orig" {
		t.Errorf("vulnerabilities attributed to %q, want example.mod/orig", got[0].Module.Path)
	}
}
