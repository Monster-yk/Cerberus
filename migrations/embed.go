// Package migrations embeds the SQL schema migrations so every binary can apply them.
package migrations

import "embed"

// FS holds every *.sql migration in this directory.
//
//go:embed *.sql
var FS embed.FS
