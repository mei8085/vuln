// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package openvex

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/vuln/internal/govulncheck"
	"golang.org/x/vuln/internal/osv"
)

// These tests protect the following contract of the govulncheck JSON protocol
// (see package golang.org/x/vuln/internal/govulncheck) when converting the
// stream to OpenVEX: findings for the same OSV can be emitted several times at
// different levels of precision (module, package, and call level), and there
// are no guarantees on the order in which messages arrive. The status of a
// VEX statement for an OSV must therefore be derived from the most precise
// evidence emitted for that OSV, independently of the arrival order. Evidence
// for one OSV or module must never be conflated with evidence for another
// OSV or module.

func vexModuleEvidence(id, module, version string) *govulncheck.Finding {
	return &govulncheck.Finding{
		OSV:          id,
		FixedVersion: "v1.0.1",
		Trace: []*govulncheck.Frame{
			{Module: module, Version: version},
		},
	}
}

func vexPackageEvidence(id, module, version, pkg string) *govulncheck.Finding {
	return &govulncheck.Finding{
		OSV:          id,
		FixedVersion: "v1.0.1",
		Trace: []*govulncheck.Frame{
			{Module: module, Version: version, Package: pkg},
		},
	}
}

func vexCallEvidence(id, module, version, pkg, function string) *govulncheck.Finding {
	return &govulncheck.Finding{
		OSV:          id,
		FixedVersion: "v1.0.1",
		Trace: []*govulncheck.Frame{
			{Module: module, Version: version, Package: pkg, Function: function},
			{Module: "example.com/main", Version: "v0.0.0", Package: "example.com/main", Function: "main"},
		},
	}
}

// vexEvidenceOrders returns all permutations of 0..n-1, starting with the
// identity permutation. It is used to check that the arrival order of the
// messages does not affect the result.
func vexEvidenceOrders(n int) [][]int {
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	var out [][]int
	var rec func(k int)
	rec = func(k int) {
		if k == n {
			out = append(out, append([]int(nil), idx...))
			return
		}
		for i := k; i < n; i++ {
			idx[k], idx[i] = idx[i], idx[k]
			rec(k + 1)
			idx[k], idx[i] = idx[i], idx[k]
		}
	}
	rec(0)
	return out
}

// vexStatements feeds cfg, the OSV entries, and the findings in the given
// order through the JSON protocol stream to a fresh OpenVEX handler and
// returns the resulting statements.
func vexStatements(t *testing.T, cfg *govulncheck.Config, entries []*osv.Entry, evidence []*govulncheck.Finding, order []int) []Statement {
	t.Helper()

	var msgs []*govulncheck.Message
	msgs = append(msgs, &govulncheck.Message{Config: cfg})
	for _, e := range entries {
		msgs = append(msgs, &govulncheck.Message{OSV: e})
	}
	for _, i := range order {
		msgs = append(msgs, &govulncheck.Message{Finding: evidence[i]})
	}

	var stream strings.Builder
	enc := json.NewEncoder(&stream)
	for _, m := range msgs {
		if err := enc.Encode(m); err != nil {
			t.Fatal(err)
		}
	}

	h := NewHandler(nil)
	if err := govulncheck.HandleJSON(strings.NewReader(stream.String()), h); err != nil {
		t.Fatal(err)
	}
	return statements(h)
}

func vexStatementByName(t *testing.T, sts []Statement, name string) Statement {
	t.Helper()
	for _, s := range sts {
		if s.Vulnerability.Name == name {
			return s
		}
	}
	t.Fatalf("no VEX statement for %s; got %v", name, sts)
	return Statement{}
}

// normalizeVEX sorts the subcomponents of each statement so that two
// equivalent sets of statements can be compared regardless of the order in
// which findings of the same level were emitted.
func normalizeVEX(sts []Statement) []Statement {
	out := make([]Statement, len(sts))
	for i, s := range sts {
		out[i] = s
		out[i].Products = slices.Clone(s.Products)
		for j, p := range s.Products {
			out[i].Products[j].Subcomponents = slices.Clone(p.Subcomponents)
			slices.SortFunc(out[i].Products[j].Subcomponents, func(a, b Component) int {
				return strings.Compare(a.ID, b.ID)
			})
		}
	}
	return out
}

// TestVEXEvidenceMergeOrder checks that the status and justification of a VEX
// statement are determined by the most precise finding for the OSV, and that
// equivalent sets of findings produce the same statement no matter in which
// order the findings arrive. In particular, a module-level finding must not
// lower a conclusion already established by package-level or call-level
// evidence.
func TestVEXEvidenceMergeOrder(t *testing.T) {
	const (
		mod  = "example.com/vulnmod"
		vers = "v1.0.0"
		pkg  = "example.com/vulnmod/pkg"
		fn   = "Vulnerable"
	)

	vulnID := "GO-2024-0001"
	entries := []*osv.Entry{{
		ID:      vulnID,
		Summary: "A test vulnerability",
		Aliases: []string{"CVE-2024-0001"},
	}}

	for _, tc := range []struct {
		name         string
		scanLevel    govulncheck.ScanLevel
		evidence     []*govulncheck.Finding
		wantStatus   string
		wantJustify  string
		wantSubcomps int
	}{
		{
			name:      "symbol scan, module then package evidence",
			scanLevel: govulncheck.ScanLevelSymbol,
			evidence: []*govulncheck.Finding{
				vexModuleEvidence(vulnID, mod, vers),
				vexPackageEvidence(vulnID, mod, vers, pkg),
			},
			wantStatus:   StatusNotAffected,
			wantJustify:  JustificationNotExecuted,
			wantSubcomps: 1,
		},
		{
			name:      "symbol scan, package then module evidence",
			scanLevel: govulncheck.ScanLevelSymbol,
			evidence: []*govulncheck.Finding{
				vexPackageEvidence(vulnID, mod, vers, pkg),
				vexModuleEvidence(vulnID, mod, vers),
			},
			wantStatus:   StatusNotAffected,
			wantJustify:  JustificationNotExecuted,
			wantSubcomps: 1,
		},
		{
			name:      "symbol scan, package then duplicate module evidence",
			scanLevel: govulncheck.ScanLevelSymbol,
			evidence: []*govulncheck.Finding{
				vexPackageEvidence(vulnID, mod, vers, pkg),
				vexModuleEvidence(vulnID, mod, vers),
				vexModuleEvidence(vulnID, mod, vers),
			},
			wantStatus:   StatusNotAffected,
			wantJustify:  JustificationNotExecuted,
			wantSubcomps: 1,
		},
		{
			name:      "package scan, module then package evidence",
			scanLevel: govulncheck.ScanLevelPackage,
			evidence: []*govulncheck.Finding{
				vexModuleEvidence(vulnID, mod, vers),
				vexPackageEvidence(vulnID, mod, vers, pkg),
			},
			wantStatus:   StatusAffected,
			wantJustify:  "",
			wantSubcomps: 1,
		},
		{
			name:      "package scan, package then module evidence",
			scanLevel: govulncheck.ScanLevelPackage,
			evidence: []*govulncheck.Finding{
				vexPackageEvidence(vulnID, mod, vers, pkg),
				vexModuleEvidence(vulnID, mod, vers),
			},
			wantStatus:   StatusAffected,
			wantJustify:  "",
			wantSubcomps: 1,
		},
		{
			name:      "symbol scan, module then call evidence",
			scanLevel: govulncheck.ScanLevelSymbol,
			evidence: []*govulncheck.Finding{
				vexModuleEvidence(vulnID, mod, vers),
				vexCallEvidence(vulnID, mod, vers, pkg, fn),
			},
			wantStatus:   StatusAffected,
			wantJustify:  "",
			wantSubcomps: 1,
		},
		{
			name:      "symbol scan, call then module evidence",
			scanLevel: govulncheck.ScanLevelSymbol,
			evidence: []*govulncheck.Finding{
				vexCallEvidence(vulnID, mod, vers, pkg, fn),
				vexModuleEvidence(vulnID, mod, vers),
			},
			wantStatus:   StatusAffected,
			wantJustify:  "",
			wantSubcomps: 1,
		},
		{
			name:      "module scan, module evidence",
			scanLevel: govulncheck.ScanLevelModule,
			evidence: []*govulncheck.Finding{
				vexModuleEvidence(vulnID, mod, vers),
			},
			wantStatus:   StatusAffected,
			wantJustify:  "",
			wantSubcomps: 1,
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := &govulncheck.Config{
				ScanLevel:   tc.scanLevel,
				ScanMode:    govulncheck.ScanModeSource,
				ScannerName: "govulncheck",
			}
			orders := vexEvidenceOrders(len(tc.evidence))
			base := vexStatements(t, cfg, entries, tc.evidence, orders[0])
			if got := len(base); got != 1 {
				t.Fatalf("got %d statements, want 1: %v", got, base)
			}

			s := vexStatementByName(t, base, vulnID)
			if s.Status != tc.wantStatus {
				t.Errorf("status = %q, want %q", s.Status, tc.wantStatus)
			}
			if s.Justification != tc.wantJustify {
				t.Errorf("justification = %q, want %q", s.Justification, tc.wantJustify)
			}
			if s.Status == StatusNotAffected && s.ImpactStatement != Impact {
				t.Errorf("impact statement = %q, want %q", s.ImpactStatement, Impact)
			}
			if s.Status == StatusAffected && s.Justification != "" {
				t.Errorf("affected statement has justification %q", s.Justification)
			}
			if got := len(s.Products[0].Subcomponents); got != tc.wantSubcomps {
				t.Errorf("got %d subcomponents, want %d: %v", got, tc.wantSubcomps, s.Products)
			}

			// Equivalent evidence sets must produce the same statement for
			// every arrival order.
			for _, order := range orders[1:] {
				got := vexStatements(t, cfg, entries, tc.evidence, order)
				if diff := cmp.Diff(normalizeVEX(base), normalizeVEX(got)); diff != "" {
					t.Errorf("statement depends on message arrival order %v (-first; +%v):\n%s", orders[0], order, diff)
				}
			}
		})
	}
}

// TestVEXEvidenceAttribution checks that each VEX statement only reports the
// vulnerability and the subcomponents of its own findings, and that the status
// of a vulnerability is not affected by evidence belonging to another
// vulnerability or module.
func TestVEXEvidenceAttribution(t *testing.T) {
	const (
		alphaMod    = "example.com/alpha"
		alphaPkg    = "example.com/alpha/pkg"
		betaMod     = "example.com/beta"
		gammaOne    = "example.com/gamma/one"
		gammaTwo    = "example.com/gamma/two"
		gammaOnePkg = "example.com/gamma/one/pkg"
		gammaTwoPkg = "example.com/gamma/two/pkg"
	)

	// Three vulnerabilities with evidence at different levels of precision
	// and for different modules. GO-2024-0001 is called in alpha,
	// GO-2024-0002 is only required via beta, and GO-2024-0003 is imported
	// through packages of two different modules.
	entries := []*osv.Entry{
		{ID: "GO-2024-0001", Summary: "Alpha vulnerability", Aliases: []string{"CVE-2024-A"}},
		{ID: "GO-2024-0002", Summary: "Beta vulnerability", Aliases: []string{"CVE-2024-B"}},
		{ID: "GO-2024-0003", Summary: "Gamma vulnerability", Aliases: []string{"CVE-2024-C"}},
	}
	evidence := []*govulncheck.Finding{
		vexCallEvidence("GO-2024-0001", alphaMod, "v1.0.0", alphaPkg, "Vulnerable"),
		vexModuleEvidence("GO-2024-0002", betaMod, "v2.0.0"),
		vexPackageEvidence("GO-2024-0003", gammaOne, "v3.0.0", gammaOnePkg),
		vexPackageEvidence("GO-2024-0003", gammaTwo, "v4.0.0", gammaTwoPkg),
	}

	cfg := &govulncheck.Config{
		ScanLevel:   govulncheck.ScanLevelSymbol,
		ScanMode:    govulncheck.ScanModeSource,
		ScannerName: "govulncheck",
	}
	orders := [][]int{
		{0, 1, 2, 3},
		{1, 0, 3, 2},
		{2, 3, 1, 0},
		{3, 0, 1, 2},
	}

	base := vexStatements(t, cfg, entries, evidence, orders[0])
	if got := len(base); got != len(entries) {
		t.Fatalf("got %d statements, want %d: %v", got, len(entries), base)
	}

	purlOf := func(module, version string) string {
		return "pkg:golang/" + url.PathEscape(module) + "@" + version
	}

	tests := []struct {
		id      string
		status  string
		justify string
		allowed []string
		foreign []string
	}{
		{"GO-2024-0001", StatusAffected, "", []string{purlOf(alphaMod, "v1.0.0")}, []string{purlOf(betaMod, "v2.0.0"), purlOf(gammaOne, "v3.0.0"), purlOf(gammaTwo, "v4.0.0")}},
		{"GO-2024-0002", StatusNotAffected, JustificationNotPresent, []string{purlOf(betaMod, "v2.0.0")}, []string{purlOf(alphaMod, "v1.0.0"), purlOf(gammaOne, "v3.0.0"), purlOf(gammaTwo, "v4.0.0")}},
		{"GO-2024-0003", StatusNotAffected, JustificationNotExecuted, []string{purlOf(gammaOne, "v3.0.0"), purlOf(gammaTwo, "v4.0.0")}, []string{purlOf(alphaMod, "v1.0.0"), purlOf(betaMod, "v2.0.0")}},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			s := vexStatementByName(t, base, tt.id)
			if s.Status != tt.status {
				t.Errorf("status = %q, want %q", s.Status, tt.status)
			}
			if s.Justification != tt.justify {
				t.Errorf("justification = %q, want %q", s.Justification, tt.justify)
			}

			e := entries[0]
			for _, entry := range entries {
				if entry.ID == tt.id {
					e = entry
				}
			}
			if s.Vulnerability.Name != e.ID {
				t.Errorf("statement name = %q, want %q", s.Vulnerability.Name, e.ID)
			}
			if want := "https://pkg.go.dev/vuln/" + e.ID; s.Vulnerability.ID != want {
				t.Errorf("statement URL = %q, want %q", s.Vulnerability.ID, want)
			}
			if s.Vulnerability.Description != e.Summary {
				t.Errorf("description = %q, want %q", s.Vulnerability.Description, e.Summary)
			}
			if diff := cmp.Diff(e.Aliases, s.Vulnerability.Aliases); diff != "" {
				t.Errorf("aliases (-want; +got):\n%s", diff)
			}

			if len(s.Products) != 1 {
				t.Fatalf("got %d products, want 1: %v", len(s.Products), s.Products)
			}
			if s.Products[0].ID != DefaultPID {
				t.Errorf("product = %q, want %q", s.Products[0].ID, DefaultPID)
			}

			var got []string
			for _, sc := range s.Products[0].Subcomponents {
				got = append(got, sc.ID)
			}
			if len(got) != len(tt.allowed) {
				t.Errorf("got subcomponents %v, want %v", got, tt.allowed)
			}
			for _, want := range tt.allowed {
				if !slices.Contains(got, want) {
					t.Errorf("missing subcomponent %q in %v", want, got)
				}
			}
			for _, foreign := range tt.foreign {
				if slices.Contains(got, foreign) {
					t.Errorf("subcomponent %q belongs to another vulnerability: %v", foreign, got)
				}
			}
		})
	}

	// The whole statement list must be the same for every interleaving of
	// messages.
	for _, order := range orders[1:] {
		got := vexStatements(t, cfg, entries, evidence, order)
		if diff := cmp.Diff(normalizeVEX(base), normalizeVEX(got)); diff != "" {
			t.Errorf("statements depend on message arrival order %v (-first; +%v):\n%s", orders[0], order, diff)
		}
	}
}
