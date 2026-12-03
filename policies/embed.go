// Package policies embeds the Rego bundle so the gateway ships as a single
// binary with no policy files to copy around.
package policies

import "embed"

// FS holds mcp.rego. Test modules are intentionally not embedded.
//
//go:embed mcp.rego
var FS embed.FS
