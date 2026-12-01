// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

// This file classifies the reachability scope of detected vulnerable
// symbols when test code is included in the scan.
//
// For every reachable vulnerable sink, govulncheck already computes a
// sliced call graph that connects the sink to all entry points that
// reach it. The classification below walks that complete graph and
// distinguishes entry points belonging to production code from entry
// points belonging to the test build. A sink is "test-only" exactly
// when every entry point reaching it is a test entry point.
//
// The classification must not be derived from the single call stack
// returned by sourceCallstacks for display: that stack is a heuristic
// witness (a shortest, low-dynamic-edge path) and can start at a test
// entry even when the sink is also reachable from a production entry
// through another path.

// testOnlyReachable reports whether vuln's CallSink is reachable only
// from test entry points among entries.
//
// entries are the entry functions retained in the sliced call graph
// (Result.EntryFunctions). The walk follows every CallSite edge upward
// from the sink, so it considers the full set of reaching entry points
// rather than one representative stack.
func testOnlyReachable(vuln *Vuln, entries []*FuncNode) bool {
	if vuln == nil || vuln.CallSink == nil || len(entries) == 0 {
		return false
	}

	entrySet := make(map[*FuncNode]struct{}, len(entries))
	for _, e := range entries {
		entrySet[e] = struct{}{}
	}

	var reachesProduction, reachesTest bool
	visited := make(map[*FuncNode]bool)
	var walk func(*FuncNode)
	walk = func(f *FuncNode) {
		if f == nil || visited[f] {
			return
		}
		visited[f] = true

		if _, isEntry := entrySet[f]; isEntry {
			if f.IsTestEntry() {
				reachesTest = true
			} else {
				reachesProduction = true
			}
		}

		for _, cs := range f.CallSites {
			if cs != nil {
				walk(cs.Parent)
			}
		}
	}
	walk(vuln.CallSink)

	// Test-only means at least one test entry reaches the sink and no
	// production entry does. A sink reached by neither (which should not
	// happen for a filtered sink) is not classified as test-only.
	return reachesTest && !reachesProduction
}
