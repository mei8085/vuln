// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package scan

import (
	"runtime"
	"testing"
)

func TestGoEnvValue(t *testing.T) {
	cfg := &config{env: []string{
		"GOOS=linux",
		"GOARCH=amd64",
		"GOOS=windows", // last assignment wins, as in os/exec's Cmd.Env
	}}

	if got, ok := cfg.goEnvValue("GOOS"); !ok || got != "windows" {
		t.Errorf("goEnvValue(GOOS) = (%q, %v), want (windows, true)", got, ok)
	}
	if got, ok := cfg.goEnvValue("GOARCH"); !ok || got != "amd64" {
		t.Errorf("goEnvValue(GOARCH) = (%q, %v), want (amd64, true)", got, ok)
	}
	if got, ok := cfg.goEnvValue("CGO_ENABLED"); ok || got != "" {
		t.Errorf("goEnvValue(CGO_ENABLED) = (%q, %v), want (\"\", false)", got, ok)
	}
}

func TestResolvePlatform(t *testing.T) {
	hostOS, hostArch := runtime.GOOS, runtime.GOARCH

	for _, tc := range []struct {
		name     string
		env      []string
		wantOS   string
		wantArch string
	}{
		{
			name:     "explicit platform",
			env:      []string{"GOOS=windows", "GOARCH=arm64"},
			wantOS:   "windows",
			wantArch: "arm64",
		},
		{
			name:     "explicit GOOS only, GOARCH from toolchain",
			env:      []string{"GOOS=darwin"},
			wantOS:   "darwin",
			wantArch: hostArch,
		},
		{
			name:     "explicit GOARCH only, GOOS from toolchain",
			env:      []string{"GOARCH=arm64"},
			wantOS:   hostOS,
			wantArch: "arm64",
		},
		{
			name:     "no explicit platform, both from toolchain defaults",
			env:      nil,
			wantOS:   hostOS,
			wantArch: hostArch,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config{env: tc.env}
			gotOS, gotArch := resolvePlatform(cfg)
			if gotOS != tc.wantOS {
				t.Errorf("GOOS = %q, want %q", gotOS, tc.wantOS)
			}
			if gotArch != tc.wantArch {
				t.Errorf("GOARCH = %q, want %q", gotArch, tc.wantArch)
			}
		})
	}
}

// TestResolvePlatformNeverEmpty guarantees that applicability filtering always
// receives a concrete platform, so vulnerabilities are never silently kept or
// dropped because of an unresolved target.
func TestResolvePlatformNeverEmpty(t *testing.T) {
	cfg := &config{env: []string{"GOOS=", "GOARCH="}}
	goos, goarch := resolvePlatform(cfg)
	if goos == "" || goarch == "" {
		t.Fatalf("resolvePlatform returned empty platform: GOOS=%q GOARCH=%q", goos, goarch)
	}
}
