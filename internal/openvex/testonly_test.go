// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package openvex

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/vuln/internal/govulncheck"
)

// TestHandlerTestOnlyStatusNotes verifies that the test-only
// classification is propagated through OpenVEX using the standard
// status_notes field, while the statement status remains "affected"
// because the vulnerable symbols are genuinely reached in the
// test-inclusive scan.
func TestHandlerTestOnlyStatusNotes(t *testing.T) {
	stream := `
{
  "config": {"protocol_version": "v1.0.0", "scan_level": "symbol", "test": true}
}
{
  "osv": {"id": "GO-TEST-ONLY", "summary": "test only vuln", "details": "d", "aliases": ["CVE-1"], "database_specific": {"url": "https://pkg.go.dev/vuln/GO-TEST-ONLY"}}
}
{
  "osv": {"id": "GO-PROD", "summary": "prod vuln", "details": "d", "database_specific": {"url": "https://pkg.go.dev/vuln/GO-PROD"}}
}
{
  "finding": {
    "osv": "GO-TEST-ONLY",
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

	var doc Document
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Statements) != 2 {
		t.Fatalf("want 2 statements, got %d", len(doc.Statements))
	}
	byID := map[string]Statement{}
	for _, s := range doc.Statements {
		byID[s.Vulnerability.Name] = s
	}

	testOnly := byID["GO-TEST-ONLY"]
	if testOnly.Status != StatusAffected {
		t.Errorf("test-only vuln stays affected; got status %q", testOnly.Status)
	}
	if testOnly.StatusNotes != TestOnlyStatusNotes {
		t.Errorf("GO-TEST-ONLY status_notes = %q, want %q", testOnly.StatusNotes, TestOnlyStatusNotes)
	}
	if testOnly.Justification != "" {
		t.Errorf("affected statement must not carry a not_affected justification; got %q", testOnly.Justification)
	}

	prod := byID["GO-PROD"]
	if prod.Status != StatusAffected {
		t.Errorf("prod vuln status = %q, want affected", prod.Status)
	}
	if prod.StatusNotes != "" {
		t.Errorf("ordinary statement must not carry status_notes; got %q", prod.StatusNotes)
	}

	// The document ID is content-based and must remain deterministic
	// for the same document shape.
	if doc.ID == "" {
		t.Error("vex document must have an @id")
	}
}

// TestHandlerTestOnlyMixedGroup verifies that an OSV with a mix of
// test-only and production call findings is not labeled test-only at
// the statement level (the production reachability dominates).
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

	var buf bytes.Buffer
	h := NewHandler(&buf)
	if err := govulncheck.HandleJSON(strings.NewReader(stream), h); err != nil {
		t.Fatal(err)
	}
	if err := h.Flush(); err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Statements) != 1 {
		t.Fatalf("want 1 statement, got %d", len(doc.Statements))
	}
	s := doc.Statements[0]
	if s.Status != StatusAffected {
		t.Errorf("mixed group status = %q, want affected", s.Status)
	}
	if s.StatusNotes != "" {
		t.Errorf("mixed group must not carry test-only status_notes; got %q", s.StatusNotes)
	}
}
