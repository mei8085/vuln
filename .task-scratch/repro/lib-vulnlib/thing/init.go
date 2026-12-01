package thing

// init is an explicit initializer that exercises the vulnerable symbol.
func init() {
	Dangerous()
}
