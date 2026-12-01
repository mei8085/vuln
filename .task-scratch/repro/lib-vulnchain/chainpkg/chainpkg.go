package chainpkg

// chained is a package-level initializer call. Its position is a real SSA
// call site even though the enclosing initializer is the synthetic init.
var chained = ChainHit()

// ChainHit is the vulnerable symbol tracked by VULN-INIT-CHAIN-3.
func ChainHit() int {
	return 0
}
