// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package sarif

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"

	"golang.org/x/vuln/internal"
	"golang.org/x/vuln/internal/govulncheck"
	"golang.org/x/vuln/internal/osv"
	"golang.org/x/vuln/internal/traces"
)

// handler for sarif output.
type handler struct {
	w    io.Writer
	cfg  *govulncheck.Config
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
		// Start with an empty config so that handlers stay usable when a
		// stream (for instance a converted one) never sends one.
		cfg:      &govulncheck.Config{},
		osvs:     make(map[string]*osv.Entry),
		findings: make(map[string][]*govulncheck.Finding),
	}
}

func (h *handler) Config(c *govulncheck.Config) error {
	if c == nil {
		// Nothing to record; keep the zero config.
		return nil
	}
	h.cfg = c
	return nil
}

func (h *handler) Progress(p *govulncheck.Progress) error {
	return nil // not needed by sarif
}

func (h *handler) SBOM(s *govulncheck.SBOM) error {
	return nil // not needed by sarif
}

func (h *handler) OSV(e *osv.Entry) error {
	if e == nil {
		// A stream may omit or null out OSV entries; findings for them are
		// still reported, using a minimal synthesized rule.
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
			// The new finding is equal to an existing one and
			// because of the invariant on h.findings, it is
			// also equal to all existing ones.
			fs = append(fs, f)
		}
		// Otherwise, the new finding is at a less precise level.
	}
	h.findings[f.OSV] = fs
	return nil
}

// Flush is used to print out to w the sarif json output.
// This is needed as sarif is not streamed.
func (h *handler) Flush() error {
	sLog := toSarif(h)
	s, err := json.MarshalIndent(sLog, "", "  ")
	if err != nil {
		return err
	}
	_, err = h.w.Write(s)
	return err
}

func toSarif(h *handler) Log {
	cfg := h.config()
	r := Run{
		Tool: Tool{
			Driver: Driver{
				Name:           cfg.ScannerName,
				Version:        cfg.ScannerVersion,
				InformationURI: "https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck",
				Properties:     *cfg,
				Rules:          rules(h),
			},
		},
		Results: results(h),
	}

	return Log{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs:    []Run{r},
	}
}

func rules(h *handler) []Rule {
	rs := make([]Rule, 0, len(h.findings)) // must not be nil
	for id := range h.findings {
		entry := h.osvs[id]
		if entry == nil {
			// The stream did not include the OSV entry. Emit a minimal
			// rule so that the result still resolves to a rule.
			entry = &osv.Entry{ID: id}
		}
		// s is either summary if it exists, or details
		// otherwise. Govulncheck text does the same.
		s := entry.Summary
		if s == "" {
			s = entry.Details
		}
		rs = append(rs, Rule{
			ID:               entry.ID,
			ShortDescription: Description{Text: fmt.Sprintf("[%s] %s", entry.ID, s)},
			FullDescription:  Description{Text: s},
			HelpURI:          fmt.Sprintf("https://pkg.go.dev/vuln/%s", entry.ID),
			Help:             Description{Text: entry.Details},
			Properties:       RuleTags{Tags: tags(entry)},
		})
	}
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].ID < rs[j].ID })
	return rs
}

// tags returns an slice of zero or
// more aliases of o.
func tags(o *osv.Entry) []string {
	if o != nil && len(o.Aliases) > 0 {
		return o.Aliases
	}
	return []string{} // must not be nil
}

func results(h *handler) []Result {
	results := make([]Result, 0, len(h.findings)) // must not be nil
	cfg := h.config()
	for osv, fs := range h.findings {
		var locs []Location
		if cfg.ScanMode != govulncheck.ScanModeBinary {
			// Attach result to the go.mod file for source analysis.
			// But there is no such place for binaries.
			locs = []Location{{PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{
					URI:       "go.mod",
					URIBaseID: SrcRootID,
				},
				Region: Region{StartLine: 1}, // for now, point to the first line
			},
				Message: Description{Text: fmt.Sprintf("Findings for vulnerability %s", osv)}, // not having a message here results in an invalid sarif
			}}
		}

		var first *govulncheck.Finding
		if len(fs) > 0 {
			first = fs[0]
		}
		res := Result{
			RuleID:    osv,
			Level:     level(first, cfg),
			Message:   Description{Text: resultMessage(fs, cfg)},
			Stacks:    stacks(h, fs),
			CodeFlows: codeFlows(h, fs),
			Locations: locs,
		}
		results = append(results, res)
	}
	sort.SliceStable(results, func(i, j int) bool { return results[i].RuleID < results[j].RuleID }) // for deterministic output
	return results
}

func resultMessage(findings []*govulncheck.Finding, cfg *govulncheck.Config) string {
	// We can infer the findings' level by just looking at the
	// top trace frame of any finding.
	var first *govulncheck.Finding
	if len(findings) > 0 {
		first = findings[0]
	}
	frame := firstOrEmpty(findingFrames(first))
	if frame.Function == "" && frame.Package == "" && frame.Module == "" {
		// No usable trace at all: report the finding without characterizing
		// how (or whether) the vulnerable code is reached.
		return "Govulncheck could not determine how your code uses this vulnerability: the finding carries no trace information."
	}
	uniqueElems := make(map[string]bool)
	if frame.Function == "" && frame.Package == "" { // module level findings
		for _, f := range findings {
			uniqueElems[firstOrEmpty(findingFrames(f)).Module] = true
		}
	} else { // symbol and package level findings
		for _, f := range findings {
			uniqueElems[firstOrEmpty(findingFrames(f)).Package] = true
		}
	}
	var elems []string
	for e := range uniqueElems {
		if e == "" {
			continue
		}
		elems = append(elems, e)
	}
	sort.Strings(elems)

	l := len(elems)
	elemList := list(elems)
	main, addition := "", ""
	const runCallAnalysis = "Run the call-level analysis to understand whether your code actually calls the vulnerabilities."
	// Whether the scan actually looked for symbols determines what we may
	// claim about findings that lack one. If the scan level is unknown (as
	// can happen when converting a stream that omits it), we cannot say the
	// code "doesn't call" the vulnerable symbols, so we stay neutral.
	knownLevel := cfg.ScanLevelKnown()
	switch {
	case frame.Function != "":
		main = fmt.Sprintf("calls vulnerable functions in %d package%s (%s).", l, choose("", "s", l == 1), elemList)
	case frame.Package != "":
		main = fmt.Sprintf("imports %d vulnerable package%s (%s)", l, choose("", "s", l == 1), elemList)
		switch {
		case knownLevel && cfg.ScanLevel.WantSymbols():
			addition = ", but doesn’t appear to call any of the vulnerable symbols."
		case knownLevel:
			addition = ". " + runCallAnalysis
		default:
			// Unknown scan level: we know the package is imported but not
			// whether the vulnerable code is called.
			addition = "."
		}
	default:
		main = fmt.Sprintf("depends on %d vulnerable module%s (%s)", l, choose("", "s", l == 1), elemList)
		switch {
		case knownLevel && cfg.ScanLevel.WantSymbols():
			addition = ", but doesn't appear to call any of the vulnerable symbols."
		case knownLevel && cfg.ScanLevel.WantPackages():
			addition = ", but doesn't appear to import any of the vulnerable symbols."
		case knownLevel:
			addition = ". " + runCallAnalysis
		default:
			// Unknown scan level: only dependency is established.
			addition = "."
		}
	}

	return fmt.Sprintf("Your code %s%s", main, addition)
}

const (
	errorLevel         = "error"
	warningLevel       = "warning"
	informationalLevel = "note"
)

func level(f *govulncheck.Finding, cfg *govulncheck.Config) string {
	trace := findingFrames(f)
	if len(trace) == 0 || trace[0].Module == "" {
		// We have no evidence about the vulnerability (no trace, or a trace
		// that does not identify a module). Do not claim anything stronger
		// than an informational result.
		return informationalLevel
	}
	fr := trace[0]
	if !cfg.ScanLevelKnown() {
		// The scan level is either absent or describes a conversion rather
		// than the scan that produced the findings. "error" means the finding
		// matches the precision the user asked for, which we cannot assert.
		// Grade by the evidence alone and pick the weakest level that any
		// possible scan level could justify, so that no severity is
		// overstated:
		//   - a called function is conclusive at every scan level -> error;
		//   - an imported package is warning at symbol/module level -> warning;
		//   - a required module is only a note at symbol level -> note.
		switch {
		case fr.Function != "":
			return errorLevel
		case fr.Package != "":
			return warningLevel
		default:
			return informationalLevel
		}
	}
	switch {
	case cfg.ScanLevel.WantSymbols():
		if fr.Function != "" {
			return errorLevel
		}
		if fr.Package != "" {
			return warningLevel
		}
		return informationalLevel
	case cfg.ScanLevel.WantPackages():
		if fr.Package != "" {
			return errorLevel
		}
		return warningLevel
	default:
		// Module level: every finding is at the desired precision.
		return errorLevel
	}
}

func stacks(h *handler, fs []*govulncheck.Finding) []Stack {
	if !isCallFinding(firstFinding(fs)) { // not call level findings
		return nil
	}

	var stacks []Stack
	for _, f := range fs {
		stacks = append(stacks, stack(h, f))
	}
	// Sort stacks for deterministic output. We sort by message
	// which is effectively sorting by full symbol name. The
	// performance should not be an issue here.
	sort.SliceStable(stacks, func(i, j int) bool { return stacks[i].Message.Text < stacks[j].Message.Text })
	return stacks
}

// stack transforms call stack in f to a sarif stack.
func stack(h *handler, f *govulncheck.Finding) Stack {
	trace := findingFrames(f)
	if len(trace) == 0 {
		return Stack{Frames: []Frame{}} // must not be nil
	}
	top := trace[len(trace)-1] // belongs to top level module
	binary := h.config().ScanMode == govulncheck.ScanModeBinary

	frames := make([]Frame, 0, len(trace)) // must not be nil
	for i := len(trace) - 1; i >= 0; i-- { // vulnerable symbol is at the top frame
		frame := trace[i]
		pos := govulncheck.Position{Line: 1, Column: 1}
		if frame.Position != nil {
			pos = *frame.Position
		}

		sf := Frame{
			Module:   frame.Module + "@" + frame.Version,
			Location: Location{Message: Description{Text: symbol(frame)}}, // show the (full) symbol name
		}
		file, base := fileURIInfo(pos.Filename, top.Module, frame.Module, frame.Version)
		if !binary {
			sf.Location.PhysicalLocation = PhysicalLocation{
				ArtifactLocation: ArtifactLocation{
					URI:       file,
					URIBaseID: base,
				},
				Region: Region{
					StartLine:   pos.Line,
					StartColumn: pos.Column,
				},
			}
		}
		frames = append(frames, sf)
	}

	return Stack{
		Frames:  frames,
		Message: Description{Text: fmt.Sprintf("A call stack for vulnerable function %s", symbol(trace[0]))},
	}
}

func codeFlows(h *handler, fs []*govulncheck.Finding) []CodeFlow {
	if !isCallFinding(firstFinding(fs)) { // not call level findings
		return nil
	}

	// group call stacks per symbol. There should
	// be one call stack currently per symbol, but
	// this might change in the future.
	m := make(map[govulncheck.Frame][]*govulncheck.Finding)
	for _, f := range fs {
		// fr.Position is currently the position
		// of the definition of the vuln symbol
		fr := *firstOrEmpty(findingFrames(f))
		m[fr] = append(m[fr], f)
	}

	var codeFlows []CodeFlow
	for fr, fs := range m {
		tfs := threadFlows(h, fs)
		codeFlows = append(codeFlows, CodeFlow{
			ThreadFlows: tfs,
			// TODO: should we instead show the message from govulncheck text output?
			Message: Description{Text: fmt.Sprintf("A summarized code flow for vulnerable function %s", symbol(&fr))},
		})
	}
	// Sort flows for deterministic output. We sort by message
	// which is effectively sorting by full symbol name. The
	// performance should not be an issue here.
	sort.SliceStable(codeFlows, func(i, j int) bool { return codeFlows[i].Message.Text < codeFlows[j].Message.Text })
	return codeFlows
}

func threadFlows(h *handler, fs []*govulncheck.Finding) []ThreadFlow {
	tfs := make([]ThreadFlow, 0, len(fs)) // must not be nil
	binary := h.config().ScanMode == govulncheck.ScanModeBinary
	for _, f := range fs {
		// traces.Compact indexes into the trace, so hand it a copy with nil
		// frames removed.
		safe := govulncheck.Finding{}
		if f != nil {
			safe = *f
		}
		safe.Trace = nonNilFrames(safe.Trace)
		trace := nonNilFrames(traces.Compact(&safe))
		if len(trace) == 0 {
			// Nothing to summarize; keep a valid, empty list of locations.
			tfs = append(tfs, ThreadFlow{Locations: []ThreadFlowLocation{}})
			continue
		}
		top := trace[len(trace)-1] // belongs to top level module

		var tf []ThreadFlowLocation
		for i := len(trace) - 1; i >= 0; i-- { // vulnerable symbol is at the top frame
			// TODO: should we, similar to govulncheck text output, only
			// mention three elements of the compact trace?
			frame := trace[i]
			pos := govulncheck.Position{Line: 1, Column: 1}
			if frame.Position != nil {
				pos = *frame.Position
			}

			tfl := ThreadFlowLocation{
				Module:   frame.Module + "@" + frame.Version,
				Location: Location{Message: Description{Text: symbol(frame)}}, // show the (full) symbol name
			}
			file, base := fileURIInfo(pos.Filename, top.Module, frame.Module, frame.Version)
			if !binary {
				tfl.Location.PhysicalLocation = PhysicalLocation{
					ArtifactLocation: ArtifactLocation{
						URI:       file,
						URIBaseID: base,
					},
					Region: Region{
						StartLine:   pos.Line,
						StartColumn: pos.Column,
					},
				}
			}
			tf = append(tf, tfl)
		}
		tfs = append(tfs, ThreadFlow{Locations: tf})
	}
	return tfs
}

func fileURIInfo(filename, top, module, version string) (string, string) {
	if top == module {
		return filename, SrcRootID
	}
	if module == internal.GoStdModulePath {
		return filename, GoRootID
	}
	return filepath.ToSlash(filepath.Join(module+"@"+version, filename)), GoModCacheID
}
