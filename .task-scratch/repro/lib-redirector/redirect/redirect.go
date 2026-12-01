// Package redirect only re-exports an init side effect: its blank import
// causes example.com/vulnchain/chainpkg's initializers to run.
package redirect

import _ "example.com/vulnchain/chainpkg"
