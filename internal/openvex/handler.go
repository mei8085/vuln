// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package openvex

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"time"

	"golang.org/x/vuln/internal/govulncheck"
	"golang.org/x/vuln/internal/osv"
)

type findingLevel int

const (
	invalid findingLevel = iota
	required
	imported
	called
)

type handler struct {
	w    io.Writer
	cfg  *govulncheck.Config
	sbom *govulncheck.SBOM
	osvs map[string]*osv.Entry
	// findings contains same-level findings for an
	// OSV at the most precise level of granularity
	// available. This means, for instance, that if
	// an osv is indeed called, then all findings for
	// the osv will have call stack info.
	findings map[string][]*govulncheck.Finding
}

func NewHandler(w io.Writer) *handler {
	return &handler{
		w: w,
		// Start with an empty config so that the handler stays usable when a
		// stream (for instance a converted one) never sends one.
		cfg:      &govulncheck.Config{},
		osvs:     make(map[string]*osv.Entry),
		findings: make(map[string][]*govulncheck.Finding),
	}
}

func (h *handler) Config(cfg *govulncheck.Config) error {
	if cfg == nil {
		// Nothing to record; keep the zero config.
		return nil
	}
	h.cfg = cfg
	return nil
}

func (h *handler) Progress(progress *govulncheck.Progress) error {
	return nil
}

func (h *handler) SBOM(s *govulncheck.SBOM) error {
	h.sbom = s
	return nil
}

func (h *handler) OSV(e *osv.Entry) error {
	if e == nil {
		// A stream may omit or null out OSV entries; findings for them are
		// still reported, using a minimal synthesized vulnerability.
		return nil
	}
	h.osvs[e.ID] = e
	return nil
}

// config returns the handler's config, never nil.
func (h *handler) config() *govulncheck.Config {
	if h.cfg == nil {
		h.cfg = &govulncheck.Config{}
	}
	return h.cfg
}

// foundAtLevel returns the level at which a specific finding is present in the
// scanned product. Findings with no usable trace, or whose first frame does not
// identify a module, report invalid, meaning the level cannot be determined
// from the evidence available.
func foundAtLevel(f *govulncheck.Finding) findingLevel {
	if f == nil || len(f.Trace) == 0 || f.Trace[0] == nil || f.Trace[0].Module == "" {
		return invalid
	}
	frame := f.Trace[0]
	if frame.Function != "" {
		return called
	}
	if frame.Package != "" {
		return imported
	}
	return required
}

// moreSpecific favors a call finding over a non-call
// finding and a package finding over a module finding.
func moreSpecific(f1, f2 *govulncheck.Finding) int {
	t1, t2 := findingFrames(f1), findingFrames(f2)
	if len(t1) > 1 && len(t2) > 1 {
		// Both are call stack findings.
		return 0
	}
	if len(t1) > 1 {
		return -1
	}
	if len(t2) > 1 {
		return 1
	}

	fr1, fr2 := firstOrEmpty(t1), firstOrEmpty(t2)
	if fr1.Function != "" && fr2.Function == "" {
		return -1
	}
	if fr1.Function == "" && fr2.Function != "" {
		return 1
	}
	if fr1.Package != "" && fr2.Package == "" {
		return -1
	}
	if fr1.Package == "" && fr2.Package != "" {
		return -1
	}
	return 0 // findings always have module info
}

func (h *handler) Finding(f *govulncheck.Finding) error {
	if f == nil {
		return nil
	}
	fs := h.findings[f.OSV]
	if len(fs) == 0 {
		fs = []*govulncheck.Finding{f}
	} else {
		if ms := moreSpecific(f, fs[0]); ms == -1 {
			// The new finding is more specific, so we need
			// to erase existing findings and add the new one.
			fs = []*govulncheck.Finding{f}
		} else if ms == 0 {
			// The new finding is at the same level of precision.
			fs = append(fs, f)
		}
		// Otherwise, the new finding is at a less precise level.
	}
	h.findings[f.OSV] = fs
	return nil
}

// findingFrames returns the non-nil frames of f's trace.
func findingFrames(f *govulncheck.Finding) []*govulncheck.Frame {
	if f == nil {
		return nil
	}
	var out []*govulncheck.Frame
	for _, fr := range f.Trace {
		if fr != nil {
			out = append(out, fr)
		}
	}
	return out
}

// firstOrEmpty returns the first frame of trace, or an empty frame when trace
// is empty.
func firstOrEmpty(trace []*govulncheck.Frame) *govulncheck.Frame {
	if len(trace) == 0 {
		return &govulncheck.Frame{}
	}
	return trace[0]
}

// Flush is used to print the vex json to w.
// This is needed as vex is not streamed.
func (h *handler) Flush() error {
	doc := toVex(h)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	_, err = h.w.Write(out)
	return err
}

func toVex(h *handler) Document {
	doc := Document{
		Context:    ContextURI,
		Author:     DefaultAuthor,
		Timestamp:  time.Now().UTC(),
		Version:    1,
		Tooling:    Tooling,
		Statements: statements(h),
	}

	id := hashVex(doc)
	doc.ID = "govulncheck/vex:" + id
	return doc
}

// Given a slice of findings, returns those findings as a set of subcomponents
// that are unique per the vulnerable artifact's PURL. Findings that do not
// identify a module do not contribute a subcomponent.
func subcomponentSet(findings []*govulncheck.Finding) []Component {
	var scs []Component
	seen := make(map[string]bool)
	for _, f := range findings {
		purl := purlFromFinding(f)
		if purl == "" || seen[purl] {
			continue
		}
		scs = append(scs, Component{ID: purl})
		seen[purl] = true
	}
	return scs
}

// statements combines all OSVs found by govulncheck and generates the list of
// vex statements with the proper affected level and justification to match the
// openVex specification.
func statements(h *handler) []Statement {
	cfg := h.config()
	var scanLevel findingLevel
	switch cfg.ScanLevel {
	case govulncheck.ScanLevelModule:
		scanLevel = required
	case govulncheck.ScanLevelPackage:
		scanLevel = imported
	case govulncheck.ScanLevelSymbol:
		scanLevel = called
	}
	// If the scan level is missing or unknown (for instance when converting a
	// legacy stream that omits it), we cannot decide what a package- or
	// module-level finding means. We must not fall back to a level at either
	// end: doing so would silently turn "imported but not called" into
	// "affected" (or vice versa).
	levelKnown := cfg.ScanLevelKnown()

	var statements []Statement
	// Iterate over findings rather than OSV entries so that a finding is
	// never dropped just because its OSV entry was missing from the stream.
	for id, fss := range h.findings {
		if len(fss) == 0 {
			continue
		}
		var entry *osv.Entry
		if e := h.osvs[id]; e != nil {
			entry = e
		}
		description := ""
		var aliases []string
		if entry != nil {
			description = entry.Summary
			if description == "" {
				description = entry.Details
			}
			aliases = entry.Aliases
		}

		s := Statement{
			Vulnerability: Vulnerability{
				ID:          fmt.Sprintf("https://pkg.go.dev/vuln/%s", id),
				Name:        id,
				Description: description,
				Aliases:     aliases,
			},
			Products: []Product{
				{
					Component:     Component{ID: DefaultPID},
					Subcomponents: subcomponentSet(fss),
				},
			},
		}

		// Findings are guaranteed to be at the same level, so we can just
		// check the first element.
		fLevel := foundAtLevel(fss[0])
		switch {
		case fLevel == invalid:
			// There is no usable evidence in the finding. Neither an
			// affected nor a not_affected claim is supported.
			s.Status = StatusUnderInvestigation
			s.ImpactStatement = ImpactUnknown
		case !levelKnown:
			// We know what the finding says but not what the scan was
			// looking for. A call is still conclusive evidence of impact;
			// anything weaker is ambiguous between scan levels.
			if fLevel == called {
				s.Status = StatusAffected
			} else {
				s.Status = StatusUnderInvestigation
				s.ImpactStatement = ImpactUnknown
			}
		case fLevel >= scanLevel:
			s.Status = StatusAffected
		default:
			s.Status = StatusNotAffected
			s.ImpactStatement = Impact
			s.Justification = JustificationNotPresent
			// We only reach this case if running in symbol mode
			if fLevel == imported {
				s.Justification = JustificationNotExecuted
			}
		}
		statements = append(statements, s)
	}

	slices.SortFunc(statements, func(a, b Statement) int {
		if a.Vulnerability.ID > b.Vulnerability.ID {
			return 1
		}
		if a.Vulnerability.ID < b.Vulnerability.ID {
			return -1
		}
		// this should never happen in practice, since statements are being
		// populated from a map with the vulnerability IDs as keys
		return 0
	})
	return statements
}

func hashVex(doc Document) string {
	// json.Marshal should never error here (because of the structure of Document).
	// If an error does occur, it won't be a jsonerror, but instead a panic
	d := Document{
		Context:    doc.Context,
		ID:         doc.ID,
		Author:     doc.Author,
		Version:    doc.Version,
		Tooling:    doc.Tooling,
		Statements: doc.Statements,
	}
	out, err := json.Marshal(d)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(out))
}
