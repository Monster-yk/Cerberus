// Package apispec embeds the OpenAPI document so the API binary can serve it.
package apispec

import _ "embed"

// OpenAPI is the raw api/openapi.yaml.
//
//go:embed openapi.yaml
var OpenAPI []byte
