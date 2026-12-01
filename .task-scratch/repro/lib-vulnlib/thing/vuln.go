package thing

// Dangerous is the vulnerable symbol tracked by VULN-INIT-DIRECT-1.
func Dangerous() {
	_ = "vulnerable behaviour"
}
