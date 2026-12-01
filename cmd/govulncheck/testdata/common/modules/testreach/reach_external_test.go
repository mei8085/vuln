// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package testreach_test

import (
	"testing"

	"example.com/testreach"
)

// TestProductionFromExternalTest exercises the production entry from an
// external test package; the gjson vulnerabilities remain
// production-reachable because testreach.Production is a production entry.
func TestProductionFromExternalTest(t *testing.T) {
	_ = testreach.Production()
}
