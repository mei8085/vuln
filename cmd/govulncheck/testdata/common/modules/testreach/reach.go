// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package testreach exercises the test-only reachability classification.
package testreach

import "github.com/tidwall/gjson"

// Production is an exported production entry point. It reaches the
// vulnerable gjson symbols through the production execution path.
func Production() string {
	return gjson.Result{}.Get("name").String()
}
