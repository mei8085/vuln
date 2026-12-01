// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package sarif

import (
	"strings"
	"testing"

	"golang.org/x/vuln/internal/govulncheck"
)

func levelFinding(module, pkg, fn string) *govulncheck.Finding {
	f := &govulncheck.Finding{OSV: "GO-1"}
	f.Trace = []*govulncheck.Frame{{Module: module, Package: pkg, Function: fn}}
	if fn != "" {
		f.Trace = append(f.Trace, &govulncheck.Frame{Module: "example.com/main", Function: "main"})
	}
	return f
}

func TestLevelUnknownScanLevel(t *testing.T) {
	known := map[govulncheck.ScanLevel]map[string]string{
		govulncheck.ScanLevelSymbol: {
			"call":   errorLevel,
			"import": warningLevel,
			"module": informationalLevel,
		},
		govulncheck.ScanLevelPackage: {
			"call":   errorLevel,
			"import": errorLevel,
			"module": warningLevel,
		},
		govulncheck.ScanLevelModule: {
			"call":   errorLevel,
			"import": errorLevel,
			"module": errorLevel,
		},
	}
	findings := map[string]*govulncheck.Finding{
		"call":   levelFinding("m", "m/p", "F"),
		"import": levelFinding("m", "m/p", ""),
		"module": levelFinding("m", "", ""),
	}
	// The unknown-level grade for each kind must be the weakest grade any
	// known scan level would assign: no overstatement is possible.
	severityRank := map[string]int{informationalLevel: 0, warningLevel: 1, errorLevel: 2}
	weakest := make(map[string]string)
	for kind := range findings {
		for _, byKind := range known {
			lvl := byKind[kind]
			if cur, ok := weakest[kind]; !ok || severityRank[lvl] < severityRank[cur] {
				weakest[kind] = lvl
			}
		}
	}

	// A legacy stream that omits the scan level.
	unknown := &govulncheck.Config{ScanMode: "source"}
	// In convert mode, the converting process's own scan level must not be
	// trusted either.
	convert := &govulncheck.Config{ScanMode: govulncheck.ScanModeConvert, ScanLevel: govulncheck.ScanLevelSymbol}
	for kind, f := range findings {
		if got := level(f, unknown); got != weakest[kind] {
			t.Errorf("unknown scan level, %s finding: level = %q, want %q", kind, got, weakest[kind])
		}
		if got := level(f, convert); got != weakest[kind] {
			t.Errorf("convert mode, %s finding: level = %q, want %q", kind, got, weakest[kind])
		}
	}
}

func TestLevelNoTrace(t *testing.T) {
	cfg := &govulncheck.Config{ScanMode: "source", ScanLevel: govulncheck.ScanLevelSymbol}
	for _, f := range []*govulncheck.Finding{nil, {}, {OSV: "GO-1"}} {
		if got := level(f, cfg); got != informationalLevel {
			t.Errorf("level = %q, want %q", got, informationalLevel)
		}
	}
}

func TestResultMessageUnknownScanLevel(t *testing.T) {
	cfg := &govulncheck.Config{ScanMode: "source"}
	for _, tc := range []struct {
		name    string
		finding *govulncheck.Finding
		// The message must not assert that the vulnerable code is not used.
		forbidden string
	}{
		{"import", levelFinding("m", "m/p", ""), "doesn’t appear to call"},
		{"module", levelFinding("m", "", ""), "doesn't appear to"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := resultMessage([]*govulncheck.Finding{tc.finding}, cfg)
			if strings.Contains(msg, tc.forbidden) {
				t.Errorf("message %q makes an unsupported claim %q", msg, tc.forbidden)
			}
			if !strings.HasSuffix(msg, ".") {
				t.Errorf("message %q does not end in a period", msg)
			}
		})
	}
}

// TestIncompleteFindingsDoNotPanic exercises the whole SARIF pipeline with
// findings a legacy or truncated stream might contain.
func TestIncompleteFindingsDoNotPanic(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *govulncheck.Config
		fs   []*govulncheck.Finding
	}{
		{
			name: "no trace, symbol scan",
			cfg:  &govulncheck.Config{ScanMode: "source", ScanLevel: govulncheck.ScanLevelSymbol},
			fs:   []*govulncheck.Finding{{OSV: "GO-1"}},
		},
		{
			name: "nil frame",
			cfg:  &govulncheck.Config{ScanMode: "source", ScanLevel: govulncheck.ScanLevelSymbol},
			fs:   []*govulncheck.Finding{{OSV: "GO-1", Trace: []*govulncheck.Frame{nil}}},
		},
		{
			name: "no config",
			fs:   []*govulncheck.Finding{levelFinding("m", "m/p", "F")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHandler(nil)
			if tc.cfg != nil {
				if err := h.Config(tc.cfg); err != nil {
					t.Fatal(err)
				}
			}
			for _, f := range tc.fs {
				if err := h.Finding(f); err != nil {
					t.Fatal(err)
				}
			}
			// Missing OSV entry: rules() must synthesize one.
			log := toSarif(h)
			if len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 {
				t.Fatalf("unexpected run/result count: %+v", log.Runs)
			}
			if len(log.Runs[0].Tool.Driver.Rules) != 1 {
				t.Fatalf("got %d rules, want 1", len(log.Runs[0].Tool.Driver.Rules))
			}
		})
	}
}
