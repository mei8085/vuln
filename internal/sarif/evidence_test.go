// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package sarif

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/vuln/internal/govulncheck"
	"golang.org/x/vuln/internal/osv"
)

// These tests protect the following contract of the govulncheck JSON protocol
// (see package golang.org/x/vuln/internal/govulncheck) when converting the
// stream to SARIF: findings for the same OSV can be emitted several times at
// different levels of precision (module, package, and call level), and there
// are no guarantees on the order in which messages arrive. A Result for an OSV
// must therefore be derived from the most precise evidence emitted for that
// OSV, independently of the arrival order, as described in package sarif.
// Evidence for one OSV or module must never be conflated with evidence for
// another OSV or module.

const (
	sarifTestMainModule  = "example.com/main"
	sarifTestMainVersion = "v0.0.0"
)

func sarifModuleEvidence(id, module, version string) *govulncheck.Finding {
	return &govulncheck.Finding{
		OSV:          id,
		FixedVersion: "v1.0.1",
		Trace: []*govulncheck.Frame{
			{Module: module, Version: version},
		},
	}
}

func sarifPackageEvidence(id, module, version, pkg string) *govulncheck.Finding {
	return &govulncheck.Finding{
		OSV:          id,
		FixedVersion: "v1.0.1",
		Trace: []*govulncheck.Frame{
			{Module: module, Version: version, Package: pkg},
		},
	}
}

func sarifCallEvidence(id, module, version, pkg, function string) *govulncheck.Finding {
	return &govulncheck.Finding{
		OSV:          id,
		FixedVersion: "v1.0.1",
		Trace: []*govulncheck.Frame{
			{Module: module, Version: version, Package: pkg, Function: function},
			{Module: sarifTestMainModule, Version: sarifTestMainVersion, Package: sarifTestMainModule, Function: "main"},
		},
	}
}

// sarifEvidenceOrders returns all permutations of 0..n-1, starting with the
// identity permutation. It is used to check that the arrival order of the
// messages does not affect the result.
func sarifEvidenceOrders(n int) [][]int {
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

// sarifLog feeds cfg, the OSV entries, and the findings in the given order
// through the JSON protocol stream to a fresh SARIF handler and returns the
// transformed log.
func sarifLog(t *testing.T, cfg *govulncheck.Config, entries []*osv.Entry, evidence []*govulncheck.Finding, order []int) Log {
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
	return toSarif(h)
}

func sarifResultByRule(t *testing.T, log Log, ruleID string) Result {
	t.Helper()
	for _, r := range log.Runs[0].Results {
		if r.RuleID == ruleID {
			return r
		}
	}
	t.Fatalf("no SARIF result for %s; got results %v", ruleID, log.Runs[0].Results)
	return Result{}
}

// TestSARIFEvidenceMergeOrder checks that the vulnerability level of a SARIF
// Result is determined by the most precise finding for the OSV, and that
// equivalent sets of findings produce the same Result no matter in which
// order the findings arrive. In particular, a module-level finding must not
// lower a conclusion already established by package-level or call-level
// evidence.
func TestSARIFEvidenceMergeOrder(t *testing.T) {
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
		name      string
		scanLevel govulncheck.ScanLevel
		evidence  []*govulncheck.Finding
		wantLevel string
		wantMsgs  []string
		wantStack bool
	}{
		{
			name:      "module and package evidence, module first",
			scanLevel: govulncheck.ScanLevelSymbol,
			evidence: []*govulncheck.Finding{
				sarifModuleEvidence(vulnID, mod, vers),
				sarifPackageEvidence(vulnID, mod, vers, pkg),
			},
			wantLevel: warningLevel,
			wantMsgs:  []string{"imports 1 vulnerable package", pkg},
			wantStack: false,
		},
		{
			name:      "module and package evidence, package first",
			scanLevel: govulncheck.ScanLevelSymbol,
			evidence: []*govulncheck.Finding{
				sarifPackageEvidence(vulnID, mod, vers, pkg),
				sarifModuleEvidence(vulnID, mod, vers),
			},
			wantLevel: warningLevel,
			wantMsgs:  []string{"imports 1 vulnerable package", pkg},
			wantStack: false,
		},
		{
			name:      "module, package, and call evidence",
			scanLevel: govulncheck.ScanLevelSymbol,
			evidence: []*govulncheck.Finding{
				sarifModuleEvidence(vulnID, mod, vers),
				sarifPackageEvidence(vulnID, mod, vers, pkg),
				sarifCallEvidence(vulnID, mod, vers, pkg, fn),
			},
			wantLevel: errorLevel,
			wantMsgs:  []string{"calls vulnerable functions in 1 package", pkg},
			wantStack: true,
		},
		{
			name:      "module and call evidence, call first",
			scanLevel: govulncheck.ScanLevelSymbol,
			evidence: []*govulncheck.Finding{
				sarifCallEvidence(vulnID, mod, vers, pkg, fn),
				sarifModuleEvidence(vulnID, mod, vers),
			},
			wantLevel: errorLevel,
			wantMsgs:  []string{"calls vulnerable functions in 1 package", pkg},
			wantStack: true,
		},
		{
			name:      "duplicate module evidence after package evidence",
			scanLevel: govulncheck.ScanLevelSymbol,
			evidence: []*govulncheck.Finding{
				sarifPackageEvidence(vulnID, mod, vers, pkg),
				sarifModuleEvidence(vulnID, mod, vers),
				sarifModuleEvidence(vulnID, mod, vers),
			},
			wantLevel: warningLevel,
			wantMsgs:  []string{"imports 1 vulnerable package", pkg},
			wantStack: false,
		},
		{
			name:      "package evidence outranks module evidence in package mode",
			scanLevel: govulncheck.ScanLevelPackage,
			evidence: []*govulncheck.Finding{
				sarifModuleEvidence(vulnID, mod, vers),
				sarifPackageEvidence(vulnID, mod, vers, pkg),
			},
			wantLevel: errorLevel,
			wantMsgs:  []string{"imports 1 vulnerable package", pkg},
			wantStack: false,
		},
		{
			name:      "module evidence",
			scanLevel: govulncheck.ScanLevelModule,
			evidence: []*govulncheck.Finding{
				sarifModuleEvidence(vulnID, mod, vers),
			},
			wantLevel: errorLevel,
			wantMsgs:  []string{"depends on 1 vulnerable module", mod},
			wantStack: false,
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := &govulncheck.Config{
				ScanLevel:   tc.scanLevel,
				ScanMode:    govulncheck.ScanModeSource,
				ScannerName: "govulncheck",
			}
			orders := sarifEvidenceOrders(len(tc.evidence))
			base := sarifLog(t, cfg, entries, tc.evidence, orders[0])

			res := sarifResultByRule(t, base, vulnID)
			if res.Level != tc.wantLevel {
				t.Errorf("result level = %q, want %q", res.Level, tc.wantLevel)
			}
			for _, want := range tc.wantMsgs {
				if !strings.Contains(res.Message.Text, want) {
					t.Errorf("result message %q does not contain %q", res.Message.Text, want)
				}
			}
			if tc.wantStack && len(res.Stacks) == 0 {
				t.Errorf("result for call-level evidence has no stacks: %+v", res)
			}
			if !tc.wantStack && len(res.Stacks) != 0 {
				t.Errorf("result for non-call evidence has stacks: %+v", res.Stacks)
			}

			// Equivalent evidence sets must produce the same result for every
			// arrival order.
			for _, order := range orders[1:] {
				got := sarifLog(t, cfg, entries, tc.evidence, order)
				if diff := cmp.Diff(base, got); diff != "" {
					t.Errorf("result depends on message arrival order %v (-first; +%v):\n%s", orders[0], order, diff)
				}
			}
		})
	}
}

// TestSARIFEvidenceAttribution checks that findings are aggregated per
// vulnerability and that the level of a vulnerability is not affected by
// evidence belonging to another vulnerability or another module.
func TestSARIFEvidenceAttribution(t *testing.T) {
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
	// through two packages of the same module path prefix.
	entries := []*osv.Entry{
		{ID: "GO-2024-0001", Summary: "Alpha vulnerability", Aliases: []string{"CVE-2024-A"}},
		{ID: "GO-2024-0002", Summary: "Beta vulnerability", Aliases: []string{"CVE-2024-B"}},
		{ID: "GO-2024-0003", Summary: "Gamma vulnerability", Aliases: []string{"CVE-2024-C"}},
	}

	alpha := sarifCallEvidence("GO-2024-0001", alphaMod, "v1.0.0", alphaPkg, "Vulnerable")
	beta := sarifModuleEvidence("GO-2024-0002", betaMod, "v2.0.0")
	gammaOneEv := sarifPackageEvidence("GO-2024-0003", gammaOne, "v3.0.0", gammaOnePkg)
	gammaTwoEv := sarifPackageEvidence("GO-2024-0003", gammaTwo, "v4.0.0", gammaTwoPkg)
	evidence := []*govulncheck.Finding{alpha, beta, gammaOneEv, gammaTwoEv}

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

	base := sarifLog(t, cfg, entries, evidence, orders[0])

	// Each result must describe only the evidence for its own vulnerability.
	resAlpha := sarifResultByRule(t, base, "GO-2024-0001")
	if resAlpha.Level != errorLevel {
		t.Errorf("GO-2024-0001 level = %q, want %q", resAlpha.Level, errorLevel)
	}
	if !strings.Contains(resAlpha.Message.Text, alphaPkg) {
		t.Errorf("GO-2024-0001 message %q does not mention %q", resAlpha.Message.Text, alphaPkg)
	}
	for _, other := range []string{betaMod, gammaOnePkg, gammaTwoPkg} {
		if strings.Contains(resAlpha.Message.Text, other) {
			t.Errorf("GO-2024-0001 message %q mentions foreign module %q", resAlpha.Message.Text, other)
		}
	}
	if len(resAlpha.Stacks) == 0 || len(resAlpha.CodeFlows) == 0 {
		t.Errorf("GO-2024-0001 has no call evidence in output: %+v", resAlpha)
	}

	// A module-level vulnerability next to a called one must keep its own,
	// lower level.
	resBeta := sarifResultByRule(t, base, "GO-2024-0002")
	if resBeta.Level != informationalLevel {
		t.Errorf("GO-2024-0002 level = %q, want %q", resBeta.Level, informationalLevel)
	}
	if !strings.Contains(resBeta.Message.Text, betaMod) {
		t.Errorf("GO-2024-0002 message %q does not mention %q", resBeta.Message.Text, betaMod)
	}
	for _, other := range []string{alphaPkg, gammaOnePkg, gammaTwoPkg} {
		if strings.Contains(resBeta.Message.Text, other) {
			t.Errorf("GO-2024-0002 message %q mentions foreign package %q", resBeta.Message.Text, other)
		}
	}
	if len(resBeta.Stacks) != 0 || len(resBeta.CodeFlows) != 0 {
		t.Errorf("GO-2024-0002 inherited call evidence: %+v", resBeta)
	}

	resGamma := sarifResultByRule(t, base, "GO-2024-0003")
	if resGamma.Level != warningLevel {
		t.Errorf("GO-2024-0003 level = %q, want %q", resGamma.Level, warningLevel)
	}
	for _, want := range []string{gammaOnePkg, gammaTwoPkg} {
		if !strings.Contains(resGamma.Message.Text, want) {
			t.Errorf("GO-2024-0003 message %q does not mention %q", resGamma.Message.Text, want)
		}
	}
	for _, other := range []string{alphaPkg, betaMod} {
		if strings.Contains(resGamma.Message.Text, other) {
			t.Errorf("GO-2024-0003 message %q mentions foreign module %q", resGamma.Message.Text, other)
		}
	}

	// Rules are associated with their own OSV entry.
	if len(base.Runs[0].Tool.Driver.Rules) != len(entries) {
		t.Errorf("got %d rules, want %d", len(base.Runs[0].Tool.Driver.Rules), len(entries))
	}
	rules := make(map[string]Rule)
	for _, r := range base.Runs[0].Tool.Driver.Rules {
		rules[r.ID] = r
	}
	for _, e := range entries {
		r, ok := rules[e.ID]
		if !ok {
			t.Errorf("missing rule for %s", e.ID)
			continue
		}
		if diff := cmp.Diff(e.Aliases, r.Properties.Tags); diff != "" {
			t.Errorf("tags for %s (-want; +got):\n%s", e.ID, diff)
		}
	}

	// The whole output must be the same for every interleaving of messages.
	for _, order := range orders[1:] {
		got := sarifLog(t, cfg, entries, evidence, order)
		if diff := cmp.Diff(base, got); diff != "" {
			t.Errorf("output depends on message arrival order %v (-first; +%v):\n%s", orders[0], order, diff)
		}
	}
}
