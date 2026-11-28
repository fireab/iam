package config

import (
	"log/slog"

	"github.com/fireab/iam/internal/platform/logging"
)

const redacted = logging.Redacted

// Secret holds a sensitive value (connection strings with passwords, provider
// credentials). It prints, logs and marshals as [REDACTED]; the value is only
// available through Reveal, so leaking it takes a deliberate call.
//
// Limits: fmt with a wrong verb (%d) prints the raw value, and errors from
// code that received Reveal() (such as a database driver echoing a DSN) are
// outside its reach; wrap such errors without the value.
type Secret string

// Reveal returns the plain value. Call it only where the value is used.
func (s Secret) Reveal() string { return string(s) }

// IsSet reports whether a value is present.
func (s Secret) IsSet() bool { return s != "" }

// String implements fmt.Stringer, so %s and %v never print the value.
func (s Secret) String() string { return redacted }

// GoString implements fmt.GoStringer, so %#v never prints the value.
func (s Secret) GoString() string { return redacted }

// LogValue implements slog.LogValuer.
func (s Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalText implements encoding.TextMarshaler (used by JSON and others).
func (s Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
