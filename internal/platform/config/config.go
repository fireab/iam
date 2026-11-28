package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// Environment names where the IAM runs. Production turns on the strict checks.
type Environment string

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
	// Issuer is the OIDC issuer URL. It can never change after Clients are
	// registered, so production requires it explicitly (docs/12-plan.md, Q6).
	Issuer      string
	Log         Log
	DatabaseURL Secret
	RedisURL    Secret
}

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

	env := Environment(r.str("IAM_ENV", string(EnvDev)))
	cfg := Config{
		Env:      env,
		HTTPAddr: r.str("IAM_HTTP_ADDR", ":8080"),
		Issuer:   r.str("IAM_ISSUER", ""),
		Log: Log{
			Level:  strings.ToLower(r.str("IAM_LOG_LEVEL", "info")),
			Format: strings.ToLower(r.str("IAM_LOG_FORMAT", "json")),
		},
		DatabaseURL: Secret(r.str("IAM_DB_URL", "")),
		RedisURL:    Secret(r.str("IAM_REDIS_URL", "")),
	}
	if cfg.Issuer == "" && env != EnvProduction {
		cfg.Issuer = "http://localhost:8080"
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
	default:
		errs = append(errs, fmt.Errorf("IAM_ENV must be dev, staging or production, got %q", c.Env))
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("IAM_LOG_LEVEL must be debug, info, warn or error, got %q", c.Log.Level))
	}
	switch c.Log.Format {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("IAM_LOG_FORMAT must be json or text, got %q", c.Log.Format))
	}
	if c.HTTPAddr == "" {
		errs = append(errs, errors.New("IAM_HTTP_ADDR must not be empty"))
	}
	if err := c.validateIssuer(); err != nil {
		errs = append(errs, err)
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
		return errors.New("IAM_ISSUER is required in production")
	}
	u, err := url.Parse(c.Issuer)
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
type reader struct {
	getenv   func(string) string
	readFile func(string) ([]byte, error)
	err      error
}

func (r *reader) str(name, fallback string) string {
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
