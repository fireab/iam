// Package buildinfo exposes version information stamped at build time with
//
//	-ldflags "-X github.com/fireab/iam/internal/buildinfo.Version=... -X .../buildinfo.Commit=..."
package buildinfo

import "fmt"

// Set by the linker; the defaults identify a local development build.
var (
	Version = "dev"
	Commit  = "unknown"
)

// String returns a one-line description of the build.
func String() string {
	return fmt.Sprintf("iam %s (commit %s)", Version, Commit)
}
