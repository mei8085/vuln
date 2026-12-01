package main

// The vulnerable symbol is invoked by a package-level variable initializer
// inside the imported package; the blank import is the user-facing anchor.
import _ "example.com/vulnlib/varinit"
