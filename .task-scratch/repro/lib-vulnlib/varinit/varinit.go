package varinit

// Config is initialized by calling the vulnerable symbol. The call lives in
// a package-level value initializer, which SSA places inside the synthesized
// package initializer "init" but keeps a real call position for.
var Config = Risky()

// Risky is the vulnerable symbol tracked by VULN-INIT-VAR-2.
func Risky() int {
	return 0
}
