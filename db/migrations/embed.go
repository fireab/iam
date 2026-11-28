// Package migrations embeds the goose SQL migrations into the binary, so
// `iam migrate` needs no files on disk (the runtime image is distroless).
//
// Migrations must be expand/contract: backward compatible with the previous
// release (docs/11-operations.md §3).
package migrations

import "embed"

// FS holds every *.sql migration in this directory.
//
//go:embed *.sql
var FS embed.FS
