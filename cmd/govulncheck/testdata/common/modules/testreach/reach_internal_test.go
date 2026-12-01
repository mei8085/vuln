// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package testreach

import (
	"testing"

	"golang.org/x/text/language"
)

// TestParseOnly reaches the vulnerable language.Parse symbol only from
// an internal test file, so GO-2021-0113 must be classified test-only.
func TestParseOnly(t *testing.T) {
	if _, err := language.Parse("en-US"); err != nil {
		t.Fatal(err)
	}
}
