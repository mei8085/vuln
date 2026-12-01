// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package govulncheck

import "testing"

func TestScanLevelIsValid(t *testing.T) {
	for _, tc := range []struct {
		level ScanLevel
		want  bool
	}{
		{ScanLevelModule, true},
		{ScanLevelPackage, true},
		{ScanLevelSymbol, true},
		{"", false},
		{"future-level", false},
	} {
		if got := tc.level.IsValid(); got != tc.want {
			t.Errorf("%q.IsValid() = %v, want %v", tc.level, got, tc.want)
		}
	}
}

func TestConfigScanLevelKnown(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *Config
		want bool
	}{
		{"nil", nil, false},
		{"source symbol", &Config{ScanMode: ScanModeSource, ScanLevel: ScanLevelSymbol}, true},
		{"source missing level", &Config{ScanMode: ScanModeSource}, false},
		{"source unknown level", &Config{ScanMode: ScanModeSource, ScanLevel: "future-level"}, false},
		// The convert-mode config describes the conversion, not the scan that
		// produced the input, so its scan level is never authoritative.
		{"convert symbol", &Config{ScanMode: ScanModeConvert, ScanLevel: ScanLevelSymbol}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.ScanLevelKnown(); got != tc.want {
				t.Errorf("ScanLevelKnown() = %v, want %v", got, tc.want)
			}
		})
	}
}
