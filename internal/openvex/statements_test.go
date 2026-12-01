// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package openvex

import (
	"testing"

	"golang.org/x/vuln/internal/govulncheck"
	"golang.org/x/vuln/internal/osv"
)

func statementFinding(osvID, module, pkg, fn string) *govulncheck.Finding {
	f := &govulncheck.Finding{OSV: osvID}
	frame := &govulncheck.Frame{Module: module, Version: "v1.0.0", Package: pkg, Function: fn}
	f.Trace = []*govulncheck.Frame{frame}
	if fn != "" {
		f.Trace = append(f.Trace, &govulncheck.Frame{Module: "example.com/main", Function: "main"})
	}
	return f
}

func TestStatementsIncompleteMetadata(t *testing.T) {
	// A finding at each level of evidence, all for the same stream, so we can
	// see how the scan-level metadata changes the VEX status.
	newHandler := func(cfg govulncheck.Config) *handler {
		h := NewHandler(nil)
		h.cfg = &cfg
		h.osvs["GO-CALLED"] = &osv.Entry{ID: "GO-CALLED", Summary: "called"}
		h.osvs["GO-IMPORTED"] = &osv.Entry{ID: "GO-IMPORTED", Summary: "imported"}
		h.osvs["GO-REQUIRED"] = &osv.Entry{ID: "GO-REQUIRED", Summary: "required"}
		for _, f := range []*govulncheck.Finding{
			statementFinding("GO-CALLED", "m", "m/p", "F"),
			statementFinding("GO-IMPORTED", "m", "m/p", ""),
			statementFinding("GO-REQUIRED", "m", "", ""),
		} {
			if err := h.Finding(f); err != nil {
				t.Fatal(err)
			}
		}
		return h
	}

	statusOf := func(h *handler) map[string]string {
		got := make(map[string]string)
		for _, s := range statements(h) {
			got[s.Vulnerability.Name] = s.Status
		}
		return got
	}

	for _, tc := range []struct {
		name string
		cfg  govulncheck.Config
		want map[string]string
	}{
		{
			name: "symbol scan",
			cfg:  govulncheck.Config{ScanMode: "source", ScanLevel: govulncheck.ScanLevelSymbol},
			want: map[string]string{
				"GO-CALLED":   StatusAffected,
				"GO-IMPORTED": StatusNotAffected,
				"GO-REQUIRED": StatusNotAffected,
			},
		},
		{
			name: "package scan",
			cfg:  govulncheck.Config{ScanMode: "source", ScanLevel: govulncheck.ScanLevelPackage},
			// Without symbol evidence we cannot say the call was not made.
			want: map[string]string{
				"GO-CALLED":   StatusAffected,
				"GO-IMPORTED": StatusAffected,
				"GO-REQUIRED": StatusNotAffected,
			},
		},
		{
			name: "module scan",
			cfg:  govulncheck.Config{ScanMode: "source", ScanLevel: govulncheck.ScanLevelModule},
			want: map[string]string{
				"GO-CALLED":   StatusAffected,
				"GO-IMPORTED": StatusAffected,
				"GO-REQUIRED": StatusAffected,
			},
		},
		{
			// A legacy stream that omits scan_level. Only a called function
			// is conclusive; the rest cannot be decided.
			name: "missing scan level",
			cfg:  govulncheck.Config{ScanMode: "source"},
			want: map[string]string{
				"GO-CALLED":   StatusAffected,
				"GO-IMPORTED": StatusUnderInvestigation,
				"GO-REQUIRED": StatusUnderInvestigation,
			},
		},
		{
			// The conversion's own config says symbol, but that describes
			// the conversion, not the scan that produced the input.
			name: "convert mode ignores its own scan level",
			cfg:  govulncheck.Config{ScanMode: govulncheck.ScanModeConvert, ScanLevel: govulncheck.ScanLevelSymbol},
			want: map[string]string{
				"GO-CALLED":   StatusAffected,
				"GO-IMPORTED": StatusUnderInvestigation,
				"GO-REQUIRED": StatusUnderInvestigation,
			},
		},
		{
			name: "unknown scan level value",
			cfg:  govulncheck.Config{ScanMode: "source", ScanLevel: govulncheck.ScanLevel("future-level")},
			want: map[string]string{
				"GO-CALLED":   StatusAffected,
				"GO-IMPORTED": StatusUnderInvestigation,
				"GO-REQUIRED": StatusUnderInvestigation,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := statusOf(newHandler(tc.cfg))
			for id, want := range tc.want {
				if got[id] != want {
					t.Errorf("%s: got status %q, want %q", id, got[id], want)
				}
			}
		})
	}
}

// TestStatementsMissingScanLevelImpact ensures that an undecidable statement
// is marked under_investigation with an explanation and, crucially, no
// justification that would imply the vulnerable code is absent.
func TestStatementsMissingScanLevelImpact(t *testing.T) {
	h := NewHandler(nil)
	h.cfg = &govulncheck.Config{ScanMode: "source"}
	h.osvs["GO-1"] = &osv.Entry{ID: "GO-1"}
	h.Finding(statementFinding("GO-1", "m", "m/p", ""))

	ss := statements(h)
	if len(ss) != 1 {
		t.Fatalf("got %d statements, want 1", len(ss))
	}
	s := ss[0]
	if s.Status != StatusUnderInvestigation {
		t.Errorf("status = %q, want %q", s.Status, StatusUnderInvestigation)
	}
	if s.Justification != "" {
		t.Errorf("justification = %q, want empty", s.Justification)
	}
	if s.ImpactStatement == "" {
		t.Error("impact statement is empty; expected an explanation for under_investigation")
	}
}

// TestStatementsNoTrace checks that findings without a trace neither panic nor
// make a risk claim.
func TestStatementsNoTrace(t *testing.T) {
	h := NewHandler(nil)
	h.cfg = &govulncheck.Config{ScanMode: "source", ScanLevel: govulncheck.ScanLevelSymbol}
	h.osvs["GO-1"] = &osv.Entry{ID: "GO-1"}
	if err := h.Finding(&govulncheck.Finding{OSV: "GO-1"}); err != nil {
		t.Fatal(err)
	}
	ss := statements(h)
	if len(ss) != 1 {
		t.Fatalf("got %d statements, want 1", len(ss))
	}
	if ss[0].Status != StatusUnderInvestigation {
		t.Errorf("status = %q, want %q", ss[0].Status, StatusUnderInvestigation)
	}
	if len(ss[0].Products[0].Subcomponents) != 0 {
		t.Errorf("got %d subcomponents for a finding with no module, want 0", len(ss[0].Products[0].Subcomponents))
	}
}

// TestStatementsMissingOSV checks that a finding whose OSV entry was not in
// the stream is still reported, rather than being silently dropped.
func TestStatementsMissingOSV(t *testing.T) {
	h := NewHandler(nil)
	h.cfg = &govulncheck.Config{ScanMode: "source", ScanLevel: govulncheck.ScanLevelSymbol}
	if err := h.Finding(statementFinding("GO-1", "m", "m/p", "F")); err != nil {
		t.Fatal(err)
	}
	ss := statements(h)
	if len(ss) != 1 {
		t.Fatalf("got %d statements, want 1", len(ss))
	}
	if ss[0].Vulnerability.Name != "GO-1" {
		t.Errorf("vulnerability name = %q, want GO-1", ss[0].Vulnerability.Name)
	}
	if ss[0].Status != StatusAffected {
		t.Errorf("status = %q, want %q", ss[0].Status, StatusAffected)
	}
}
