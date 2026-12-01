package main

import "example.com/vulnlib/thing"

// callVulnerable performs a direct, statically resolved call to the
// vulnerable symbol; this is the contrast case with a real call-site line.
func callVulnerable() {
	thing.Dangerous()
}
