// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package sarif

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/vuln/internal/govulncheck"
)

// TestHandlerTestOnly verifies that the test-only reachability
// classification is propagated into SARIF results as a property bag
// entry and into human-readable messages, while ordinary findings
// keep their original shape.
func TestHandlerTestOnly(t *testing.T) {
	stream := `
{
  "config": {
    "protocol_version": "v1.0.0",
    "scanner_name": "govulncheck",
    "scan_level": "symbol",
    "scan_mode": "source",
    "test": true
  }
}
{
  "osv": {
    "id": "GO-TEST-ONLY",
    "summary": "test only vuln",
    "details": "details",
    "database_specific": {"url": "https://pkg.go.dev/vuln/GO-TEST-ONLY"}
  }
}
{
  "osv": {
    "id": "GO-PROD",
    "summary": "prod vuln",
    "details": "details",
    "database_specific": {"url": "https://pkg.go.dev/vuln/GO-PROD"}
  }
}
{
  "finding": {
    "osv": "GO-TEST-ONLY",
    "fixed_version": "v1.1.0",
    "test_only": true,
    "trace": [
      {"module": "example.com/vulnlib", "version": "v1.0.0", "package": "example.com/vulnlib", "function": "VulnTest"},
      {"module": "example.com/shop", "package": "example.com/shop", "function": "TestOnly"}
    ]
  }
}
{
  "finding": {
    "osv": "GO-PROD",
    "fixed_version": "v2.1.0",
    "trace": [
      {"module": "example.com/otherlib", "version": "v2.0.0", "package": "example.com/otherlib", "function": "VulnProd"},
      {"module": "example.com/shop", "package": "example.com/shop", "function": "main"}
    ]
  }
}`

	var buf bytes.Buffer
	h := NewHandler(&buf)
	if err := govulncheck.HandleJSON(strings.NewReader(stream), h); err != nil {
		t.Fatal(err)
	}
	if err := h.Flush(); err != nil {
		t.Fatal(err)
	}

	var log Log
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("want 1 run, got %d", len(log.Runs))
	}
	driverProps := log.Runs[0].Tool.Driver.Properties
	if !driverProps.Test {
		t.Errorf("SARIF driver properties must record test scan; got %+v", driverProps)
	}

	results := log.Runs[0].Results
	if len(results) != 2 {
		t.Fatalf("want 2 results, got %d: %+v", len(results), results)
	}
	byID := map[string]Result{}
	for _, r := range results {
		byID[r.RuleID] = r
	}

	testOnly := byID["GO-TEST-ONLY"]
	if testOnly.Properties == nil || !testOnly.Properties.TestOnly {
		t.Errorf("GO-TEST-ONLY result must carry properties.testOnly=true; got %+v", testOnly.Properties)
	}
	if !strings.Contains(testOnly.Message.Text, "reachable only from test code") {
		t.Errorf("GO-TEST-ONLY message must mention test-only reachability; got %q", testOnly.Message.Text)
	}
	if len(testOnly.Stacks) != 1 {
		t.Fatalf("want 1 stack, got %d", len(testOnly.Stacks))
	}
	if got := testOnly.Stacks[0].Message.Text; !strings.Contains(got, "reachable only from test code") {
		t.Errorf("stack message must carry test-only note; got %q", got)
	}
	if len(testOnly.CodeFlows) != 1 || !strings.Contains(testOnly.CodeFlows[0].Message.Text, "reachable only from test code") {
		t.Errorf("code flow message must carry test-only note; got %+v", testOnly.CodeFlows)
	}
	if testOnly.Level != errorLevel {
		t.Errorf("test-only called finding keeps error level; got %q", testOnly.Level)
	}

	prod := byID["GO-PROD"]
	if prod.Properties != nil {
		t.Errorf("ordinary finding must not emit properties; got %+v", prod.Properties)
	}
	if strings.Contains(prod.Message.Text, "test code") {
		t.Errorf("ordinary finding message must be unchanged; got %q", prod.Message.Text)
	}
	if len(prod.Stacks) == 1 && strings.Contains(prod.Stacks[0].Message.Text, "test code") {
		t.Errorf("ordinary stack message must be unchanged; got %q", prod.Stacks[0].Message.Text)
	}
}

// TestHandlerTestOnlyMixedGroup checks that an OSV with one test-only
// symbol and one production symbol is not marked as a whole test-only
// result, while the per-stack annotation is still present.
func TestHandlerTestOnlyMixedGroup(t *testing.T) {
	stream := `
{
  "config": {"protocol_version": "v1.0.0", "scan_level": "symbol"}
}
{
  "osv": {"id": "GO-MIXED", "summary": "mixed", "details": "d", "database_specific": {"url": "https://pkg.go.dev/vuln/GO-MIXED"}}
}
{
  "finding": {
    "osv": "GO-MIXED",
    "test_only": true,
    "trace": [
      {"module": "m", "package": "m/p", "function": "VulnTest"},
      {"module": "main", "package": "main", "function": "TestX"}
    ]
  }
}
{
  "finding": {
    "osv": "GO-MIXED",
    "trace": [
      {"module": "m", "package": "m/p", "function": "VulnProd"},
      {"module": "main", "package": "main", "function": "main"}
    ]
  }
}`

	h := NewHandler(&bytes.Buffer{})
	if err := govulncheck.HandleJSON(strings.NewReader(stream), h); err != nil {
		t.Fatal(err)
	}
	rs := results(h)
	if len(rs) != 1 {
		t.Fatalf("want 1 aggregated result, got %d", len(rs))
	}
	r := rs[0]
	if r.Properties != nil {
		t.Errorf("mixed OSV must not be flagged test-only at result level; got %+v", r.Properties)
	}
	var annotated, plain int
	for _, st := range r.Stacks {
		if strings.Contains(st.Message.Text, "reachable only from test code") {
			annotated++
		} else {
			plain++
		}
	}
	if annotated != 1 || plain != 1 {
		t.Errorf("want 1 annotated and 1 plain stack, got %d annotated / %d plain; stacks: %v",
			annotated, plain, fmt.Sprint(r.Stacks))
	}
}
