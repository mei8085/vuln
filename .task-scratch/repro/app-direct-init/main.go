package main

func main() {
	// The vulnerable code is never called from main; it is reached
	// exclusively through package initialization triggered by the blank
	// import in imports.go.
}
