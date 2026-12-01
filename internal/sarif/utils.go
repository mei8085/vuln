// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package sarif

import (
	"strings"

	"golang.org/x/vuln/internal/govulncheck"
)

func choose(s1, s2 string, cond bool) string {
	if cond {
		return s1
	}
	return s2
}

func list(elems []string) string {
	l := len(elems)
	if l == 0 {
		return ""
	}
	if l == 1 {
		return elems[0]
	}

	cList := strings.Join(elems[:l-1], ", ")
	return cList + choose("", ",", l == 2) + " and " + elems[l-1]
}

// findingFrames returns the non-nil frames of f's trace.
//
// Findings from a converted stream may be incomplete (for instance a legacy
// producer may omit or null out the trace). Callers can test the returned
// slice's length instead of indexing into an empty or nil-filled trace.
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

// nonNilFrames returns frames with any nil entries removed, so that iteration
// over the result is safe.
func nonNilFrames(frames []*govulncheck.Frame) []*govulncheck.Frame {
	var out []*govulncheck.Frame
	for _, fr := range frames {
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

// firstFinding returns the first finding of fs, or nil when fs is empty.
func firstFinding(fs []*govulncheck.Finding) *govulncheck.Finding {
	if len(fs) == 0 {
		return nil
	}
	return fs[0]
}

// isCallFinding reports whether f carries call-level evidence, that is a
// trace whose top frame names a function. Incomplete findings (nil, empty, or
// missing the function) are not treated as call findings.
func isCallFinding(f *govulncheck.Finding) bool {
	trace := findingFrames(f)
	return len(trace) > 0 && trace[0].Module != "" && trace[0].Function != ""
}

// symbol is simplified adaptation of internal/scan/symbol.
func symbol(fr *govulncheck.Frame) string {
	if fr.Function == "" {
		return ""
	}
	sym := strings.Split(fr.Function, "$")[0]
	if fr.Receiver != "" {
		sym = fr.Receiver + "." + sym
	}
	if fr.Package != "" {
		sym = fr.Package + "." + sym
	}
	return sym
}
