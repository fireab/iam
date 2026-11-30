package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/fireab/iam/internal/platform/logging"
)

// Environment names where the IAM runs. Staging and production turn on the
// strict checks; dev relaxes them for local work.
type Environment string

// The supported environments.
const (
	EnvDev        Environment = "dev"
	EnvStaging    Environment = "staging"
	EnvProduction Environment = "production"
)

// Config is the process configuration. It is read once at startup from IAM_*
// environment variables; any variable can instead be read from a file by
// setting <NAME>_FILE (how Docker secrets are mounted, docs/11-operations.md).
type Config struct {
	Env      Environment
	HTTPAddr string
	// MetricsAddr is the internal listener for /metrics. Never publish it.
	MetricsAddr string
	// Issuer is the OIDC issuer URL. It can never change after Clients are
	// registered, so production requires it explicitly (docs/12-plan.md, Q6).
	Issuer string
	Log    Log
	// DatabaseURL is the application role (RLS enforced, not the table owner).
	DatabaseURL Secret
	// MigrateDatabaseURL is the migrator role (owner, DDL) for `iam migrate`.
	// In dev it falls back to DatabaseURL; staging and production require it.
	MigrateDatabaseURL Secret
	RedisURL           Secret
	// Passwords configures password hashing and the breached-password check.
	Passwords Passwords
	// MasterKeyFile is the path of the master key file (a Docker secret).
	// The key itself is never read from an environment variable
	// (docs/08-security.md §3).
	MasterKeyFile string
}

// Passwords configures password hashing (docs/08 §2, docs/02 §6).
type Passwords struct {
	Argon2MemoryKiB uint32 // IAM_ARGON2_MEMORY_KIB, default 65536 (64 MiB)
	Argon2Time      uint32 // IAM_ARGON2_TIME, default 3
	Argon2Workers   int    // IAM_ARGON2_WORKERS, default 4
	Argon2Queue     int    // IAM_ARGON2_QUEUE, default 256
	// BreachCheck is "hibp" (embedded list plus the HIBP range API) or
	// "local" (embedded list only). IAM_BREACH_CHECK; default hibp, local
	// in dev so development needs no internet.
	BreachCheck string
}

// The breached-password check modes.
const (
	BreachCheckHIBP  = "hibp"
	BreachCheckLocal = "local"
)

// Log configures the process logger.
type Log struct {
	Level  string // debug, info, warn, error
	Format string // json or text
}

// Load reads the configuration from the process environment.
func Load() (Config, error) {
	return load(os.Getenv, os.ReadFile)
}

// load is Load with injectable lookups, for tests.
func load(getenv func(string) string, readFile func(string) ([]byte, error)) (Config, error) {
	r := reader{getenv: getenv, readFile: readFile}

	// IAM_ENV has no default: a deployment that forgets it must fail, not
	// silently run with the relaxed dev rules.
	env := Environment(r.lookup("IAM_ENV", ""))
	cfg := Config{
		Env:         env,
		HTTPAddr:    r.lookup("IAM_HTTP_ADDR", ":8080"),
		MetricsAddr: r.lookup("IAM_METRICS_ADDR", ":9090"),
		Issuer:      r.lookup("IAM_ISSUER", ""),
		Log: Log{
			Level:  strings.ToLower(r.lookup("IAM_LOG_LEVEL", "info")),
			Format: strings.ToLower(r.lookup("IAM_LOG_FORMAT", "json")),
		},
		DatabaseURL:        Secret(r.lookup("IAM_DB_URL", "")),
		MigrateDatabaseURL: Secret(r.lookup("IAM_MIGRATE_DB_URL", "")),
		RedisURL:           Secret(r.lookup("IAM_REDIS_URL", "")),
		MasterKeyFile:      getenv("IAM_MASTER_KEY_FILE"),
		Passwords: Passwords{
			Argon2MemoryKiB: uint32(r.number("IAM_ARGON2_MEMORY_KIB", 64*1024, 8*1024, 1024*1024)), // #nosec G115 -- bounded
			Argon2Time:      uint32(r.number("IAM_ARGON2_TIME", 3, 1, 20)),                         // #nosec G115 -- bounded
			Argon2Workers:   r.number("IAM_ARGON2_WORKERS", 4, 1, 256),
			Argon2Queue:     r.number("IAM_ARGON2_QUEUE", 256, 0, 100000),
		},
	}
	defaultBreach := BreachCheckHIBP
	if env == EnvDev {
		defaultBreach = BreachCheckLocal
	}
	cfg.Passwords.BreachCheck = strings.ToLower(r.lookup("IAM_BREACH_CHECK", defaultBreach))
	if cfg.Issuer == "" && env == EnvDev {
		cfg.Issuer = "http://localhost:8080"
	}
	if cfg.MasterKeyFile == "" {
		cfg.MasterKeyFile = "/run/secrets/iam_master_key"
	}
	if !cfg.MigrateDatabaseURL.IsSet() && env == EnvDev {
		cfg.MigrateDatabaseURL = cfg.DatabaseURL
	}

	if err := errors.Join(r.err, cfg.validate()); err != nil {
		return Config{}, fmt.Errorf("invalid configuration: %w", err)
	}
	return cfg, nil
}

func (c Config) validate() error {
	var errs []error
	switch c.Env {
	case EnvDev, EnvStaging, EnvProduction:
	case "":
		errs = append(errs, errors.New("IAM_ENV is required (dev, staging or production)"))
	default:
		errs = append(errs, fmt.Errorf("IAM_ENV must be dev, staging or production, got %q", c.Env))
	}
	if err := logging.Check(c.Log.Format, c.Log.Level); err != nil {
		errs = append(errs, fmt.Errorf("IAM_LOG_FORMAT/IAM_LOG_LEVEL: %w", err))
	}
	if c.HTTPAddr == "" {
		errs = append(errs, errors.New("IAM_HTTP_ADDR must not be empty"))
	}
	if c.MetricsAddr == "" {
		errs = append(errs, errors.New("IAM_METRICS_ADDR must not be empty"))
	}
	// The issuer rules depend on the environment, so check them only once the
	// environment itself is valid.
	if c.Env == EnvDev || c.Env == EnvStaging || c.Env == EnvProduction {
		if err := c.validateIssuer(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Passwords.BreachCheck != BreachCheckHIBP && c.Passwords.BreachCheck != BreachCheckLocal {
		errs = append(errs, fmt.Errorf("IAM_BREACH_CHECK must be hibp or local, got %q", c.Passwords.BreachCheck))
	}
	if c.Env == EnvProduction && c.Log.Format != "json" {
		errs = append(errs, errors.New("IAM_LOG_FORMAT must be json in production"))
	}
	return errors.Join(errs...)
}

// validateIssuer applies the OIDC issuer rules: an absolute URL without query
// or fragment, and https outside dev.
func (c Config) validateIssuer() error {
	if c.Issuer == "" {
		return fmt.Errorf("IAM_ISSUER is required in %s", c.Env)
	}
	u, err := url.Parse(c.Issuer)
	if err == nil && u.User != nil {
		// Don't echo the value: it contains credentials.
		return errors.New("IAM_ISSUER must not contain user information")
	}
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("IAM_ISSUER must be an absolute http(s) URL, got %q", c.Issuer)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("IAM_ISSUER must not have a query or fragment, got %q", c.Issuer)
	}
	if u.Scheme != "https" && c.Env != EnvDev {
		return fmt.Errorf("IAM_ISSUER must use https in %s, got %q", c.Env, c.Issuer)
	}
	return nil
}

// reader resolves NAME or NAME_FILE and collects errors instead of failing on
// the first one, so a misconfigured deployment sees every problem at once.
//
// Note for later tickets: the master key must never come from a plain
// environment variable (docs/08-security.md §2). Read it from a file path only.
type reader struct {
	getenv   func(string) string
	readFile func(string) ([]byte, error)
	err      error
}

// number reads an integer setting with a default and inclusive bounds.
func (r *reader) number(name string, fallback, lo, hi int) int {
	v := r.lookup(name, "")
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < lo || n > hi {
		r.err = errors.Join(r.err, fmt.Errorf("%s must be an integer from %d to %d, got %q", name, lo, hi, v))
		return fallback
	}
	return n
}

// lookup returns the value of NAME, the contents of the file named by
// NAME_FILE, or fallback when neither is set.
func (r *reader) lookup(name, fallback string) string {
	value, file := r.getenv(name), r.getenv(name+"_FILE")
	switch {
	case value != "" && file != "":
		r.err = errors.Join(r.err, fmt.Errorf("set only one of %s and %s_FILE", name, name))
		return ""
	case file != "":
		b, err := r.readFile(file)
		if err != nil {
			r.err = errors.Join(r.err, fmt.Errorf("read %s_FILE: %w", name, err))
			return ""
		}
		// Secret files usually end with a newline; it is never part of the value.
		return strings.TrimRight(string(b), "\r\n")
	case value != "":
		return value
	default:
		return fallback
	}
}
