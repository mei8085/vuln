package main

// Blank import of a package that itself only blank-imports the vulnerable
// package: a two-hop init-provenance chain.
import _ "example.com/redirector/redirect"
