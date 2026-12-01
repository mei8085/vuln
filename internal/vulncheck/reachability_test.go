// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vulncheck

import (
	"go/token"
	"testing"

	"golang.org/x/tools/go/packages"
)

// testNode builds a FuncNode with the given package path and source
// file name for reachability classification tests.
func testNode(pkgPath, filename, name string) *FuncNode {
	pkg := &packages.Package{PkgPath: pkgPath}
	if pkgPath == "example.com/shop_test" {
		pkg.ForTest = "example.com/shop"
	}
	if pkgPath == "example.com/shop.test" {
		// Generated test driver: PkgPath already ends with .test.
	}
	fn := &FuncNode{
		Name:    name,
		Package: pkg,
	}
	if filename != "" {
		pos := token.Position{Filename: filename, Line: 10, Column: 1}
		fn.Pos = &pos
	}
	return fn
}

// link adds a call site from caller to callee, mirroring the
// FuncNode.CallSites representation produced by vulnCallGraph.
func link(caller, callee *FuncNode) {
	callee.CallSites = append(callee.CallSites, &CallSite{Parent: caller})
}

func TestTestOnlyReachable(t *testing.T) {
	prodEntry := testNode("example.com/shop", "main.go", "main")
	testEntry := testNode("example.com/shop", "main_test.go", "TestOnly")
	extTestEntry := testNode("example.com/shop_test", "widget_test.go", "TestExternal")
	driverEntry := testNode("example.com/shop.test", "", "main")
	sink := testNode("example.com/vulnlib", "vuln.go", "Vuln")

	// Every entry reaches the sink directly.
	link(prodEntry, sink)
	link(testEntry, sink)
	link(extTestEntry, sink)
	link(driverEntry, sink)

	vuln := &Vuln{CallSink: sink}
	if testOnlyReachable(vuln, []*FuncNode{prodEntry, testEntry, extTestEntry, driverEntry}) {
		t.Errorf("sink reachable from a production entry must not be test-only")
	}

	// Remove the production path: the same sink is now reached only by
	// test entries of all three kinds (internal test function, external
	// test package, generated test driver).
	sink2 := testNode("example.com/vulnlib", "vuln.go", "Vuln2")
	link(testEntry, sink2)
	link(extTestEntry, sink2)
	link(driverEntry, sink2)
	if !testOnlyReachable(&Vuln{CallSink: sink2}, []*FuncNode{testEntry, extTestEntry, driverEntry}) {
		t.Errorf("sink reached only by test entries must be classified test-only")
	}
}

// TestTestOnlyReachableNotBasedOnDisplayStack verifies the core semantic
// requirement: classification considers the full graph. The heuristic
// display stack may pick a short test path while a longer production
// path also reaches the sink; the sink must still be classified as
// production-reachable.
func TestTestOnlyReachableFullGraph(t *testing.T) {
	// Production chain: prodMain -> prodHelper -> sink (longer path).
	prodMain := testNode("example.com/shop", "main.go", "main")
	prodHelper := testNode("example.com/shop", "helper.go", "Helper")
	sink := testNode("example.com/vulnlib", "vuln.go", "Vuln")
	link(prodHelper, sink)
	link(prodMain, prodHelper)

	// Short test path: testFunc -> sink (would be the chosen display
	// stack by shortest-path heuristics).
	testFunc := testNode("example.com/shop", "main_test.go", "TestShort")
	link(testFunc, sink)

	entries := []*FuncNode{prodMain, testFunc}
	if testOnlyReachable(&Vuln{CallSink: sink}, entries) {
		t.Fatalf("sink with both a production and a test reaching entry must not be test-only, " +
			"even if the representative display stack is the short test path")
	}

	// The same graph traversal must survive cycles (recursive calls).
	recursive := testNode("example.com/shop", "main.go", "Rec")
	link(recursive, recursive)
	sink3 := testNode("example.com/vulnlib", "vuln.go", "Vuln3")
	link(recursive, sink3)
	if testOnlyReachable(&Vuln{CallSink: sink3}, []*FuncNode{recursive}) {
		t.Errorf("production recursive entry must not be test-only")
	}
}

func TestFuncNodeIsTestEntry(t *testing.T) {
	tests := []struct {
		name string
		fn   *FuncNode
		want bool
	}{
		{"production main", testNode("example.com/shop", "main.go", "main"), false},
		{"production exported func", testNode("example.com/shop/widget", "widget.go", "Make"), false},
		{"internal test func by position", testNode("example.com/shop", "main_test.go", "TestX"), true},
		{"external test package metadata", testNode("example.com/shop/widget_test", "widget_test.go", "TestY"), true},
		{"generated test driver by path", testNode("example.com/shop.test", "", "main"), true},
		{"test helper with missing package metadata but test file", &FuncNode{
			Name:    "helper",
			Package: &packages.Package{PkgPath: "example.com/shop"},
			Pos:     &token.Position{Filename: "/tmp/x/helper_test.go", Line: 1},
		}, true},
		{"nil node", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.fn.IsTestEntry(); got != tc.want {
				t.Errorf("IsTestEntry() = %v, want %v", got, tc.want)
			}
		})
	}
}
