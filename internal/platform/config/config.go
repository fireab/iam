package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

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
	// RateLimits configures request limits (docs/08 §5).
	RateLimits RateLimits
	// Notify selects the email and SMS providers.
	Notify Notify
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

// The notification providers.
const (
	ProviderNone = "none"
	ProviderSMTP = "smtp" // email only
	ProviderHTTP = "http"
	ProviderSink = "sink" // SMS only, dev only: each SMS arrives as an email
)

// Notify selects the providers of email and SMS (docs/09): changing one
// needs configuration only.
type Notify struct {
	EmailProvider string // IAM_EMAIL_PROVIDER: smtp, http or none (default)
	EmailFrom     string // IAM_EMAIL_FROM
	SMTPURL       Secret // IAM_SMTP_URL, may carry the credentials
	EmailAPI      ProviderAPI
	SMSProvider   string // IAM_SMS_PROVIDER: http, sink or none (default)
	SMSFrom       string // IAM_SMS_FROM: number or sender name
	SMSAPI        ProviderAPI
	// PhoneRegion is the country (ISO 3166-1 alpha-2) of phone numbers typed
	// without a country code. IAM_PHONE_REGION, default ET.
	PhoneRegion string
}

// ProviderAPI is the HTTP API of a provider (notify.HTTPConfig):
// IAM_EMAIL_API_* or IAM_SMS_API_*.
type ProviderAPI struct {
	URL  string // _URL
	Key  Secret // _KEY
	Auth string // _AUTH: the header with the key; default "Authorization: Bearer {key}"
	Body string // _BODY: the JSON body with placeholders; default per channel
}

// RateRule is a limit of Limit events per Window, written "N/duration".
type RateRule struct {
	Limit  int
	Window time.Duration
}

// RateLimits are the request limits (docs/08 §5), each IAM_RL_<NAME> as
// "N/duration", and the failed-password lock per Identifier.
type RateLimits struct {
	LoginIP     RateRule // IAM_RL_LOGIN_IP, default 60/5m: sign-in form posts per IP
	TokenIP     RateRule // IAM_RL_TOKEN_IP, default 300/1m
	TokenClient RateRule // IAM_RL_TOKEN_CLIENT, default 600/1m
	AuthorizeIP RateRule // IAM_RL_AUTHORIZE_IP, default 120/1m
	RevokeIP    RateRule // IAM_RL_REVOKE_IP, default 60/1m
	// Introspection is called by APIs, often once per request they serve.
	IntrospectIP     RateRule // IAM_RL_INTROSPECT_IP, default 6000/1m
	IntrospectClient RateRule // IAM_RL_INTROSPECT_CLIENT, default 6000/1m
	// The Management API: per Service Client, and per Account under /me.
	APIClient  RateRule // IAM_RL_API_CLIENT, default 600/1m
	APIAccount RateRule // IAM_RL_API_ACCOUNT, default 120/1m
	// Password reset codes asked for, whether or not an Account has the
	// Identifier (docs/04 F12).
	ResetIdentifier RateRule // IAM_RL_RESET_IDENTIFIER, default 5/1h
	ResetIP         RateRule // IAM_RL_RESET_IP, default 30/1h
	// SMS sent, across all Tenants: SMS costs money (docs/08 §5).
	SMSNumber  RateRule // IAM_RL_SMS_NUMBER, default 5/1h: per number, and per Account
	SMSIP      RateRule // IAM_RL_SMS_IP, default 20/1h
	SMSCountry RateRule // IAM_RL_SMS_COUNTRY, default 1000/1h
	// LoginBackoffAfter failed passwords within LoginFailureWindow start
	// the back-off (1 s doubling, at most LoginBackoffMax); LoginLockAfter
	// lock the Identifier for LoginLockFor.
	LoginFailureWindow time.Duration // IAM_LOGIN_FAILURE_WINDOW, default 15m
	LoginBackoffAfter  int           // IAM_LOGIN_BACKOFF_AFTER, default 5
	LoginBackoffMax    time.Duration // IAM_LOGIN_BACKOFF_MAX, default 5m
	LoginLockAfter     int           // IAM_LOGIN_LOCK_AFTER, default 10
	LoginLockFor       time.Duration // IAM_LOGIN_LOCK_FOR, default 15m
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
	cfg.RateLimits = RateLimits{
		LoginIP:            r.rate("IAM_RL_LOGIN_IP", RateRule{60, 5 * time.Minute}),
		TokenIP:            r.rate("IAM_RL_TOKEN_IP", RateRule{300, time.Minute}),
		TokenClient:        r.rate("IAM_RL_TOKEN_CLIENT", RateRule{600, time.Minute}),
		AuthorizeIP:        r.rate("IAM_RL_AUTHORIZE_IP", RateRule{120, time.Minute}),
		RevokeIP:           r.rate("IAM_RL_REVOKE_IP", RateRule{60, time.Minute}),
		IntrospectIP:       r.rate("IAM_RL_INTROSPECT_IP", RateRule{6000, time.Minute}),
		IntrospectClient:   r.rate("IAM_RL_INTROSPECT_CLIENT", RateRule{6000, time.Minute}),
		APIClient:          r.rate("IAM_RL_API_CLIENT", RateRule{600, time.Minute}),
		APIAccount:         r.rate("IAM_RL_API_ACCOUNT", RateRule{120, time.Minute}),
		ResetIdentifier:    r.rate("IAM_RL_RESET_IDENTIFIER", RateRule{5, time.Hour}),
		ResetIP:            r.rate("IAM_RL_RESET_IP", RateRule{30, time.Hour}),
		SMSNumber:          r.rate("IAM_RL_SMS_NUMBER", RateRule{5, time.Hour}),
		SMSIP:              r.rate("IAM_RL_SMS_IP", RateRule{20, time.Hour}),
		SMSCountry:         r.rate("IAM_RL_SMS_COUNTRY", RateRule{1000, time.Hour}),
		LoginFailureWindow: r.duration("IAM_LOGIN_FAILURE_WINDOW", 15*time.Minute, time.Minute, 24*time.Hour),
		LoginBackoffAfter:  r.number("IAM_LOGIN_BACKOFF_AFTER", 5, 1, 100),
		LoginBackoffMax:    r.duration("IAM_LOGIN_BACKOFF_MAX", 5*time.Minute, time.Second, time.Hour),
		LoginLockAfter:     r.number("IAM_LOGIN_LOCK_AFTER", 10, 1, 1000),
		LoginLockFor:       r.duration("IAM_LOGIN_LOCK_FOR", 15*time.Minute, time.Minute, 24*time.Hour),
	}
	api := func(prefix string) ProviderAPI {
		return ProviderAPI{URL: r.lookup(prefix+"_URL", ""), Key: Secret(r.lookup(prefix+"_KEY", "")),
			Auth: r.lookup(prefix+"_AUTH", ""), Body: r.lookup(prefix+"_BODY", "")}
	}
	cfg.Notify = Notify{
		EmailProvider: strings.ToLower(r.lookup("IAM_EMAIL_PROVIDER", ProviderNone)),
		EmailFrom:     r.lookup("IAM_EMAIL_FROM", ""),
		SMTPURL:       Secret(r.lookup("IAM_SMTP_URL", "")),
		EmailAPI:      api("IAM_EMAIL_API"),
		SMSProvider:   strings.ToLower(r.lookup("IAM_SMS_PROVIDER", ProviderNone)),
		SMSFrom:       r.lookup("IAM_SMS_FROM", ""),
		SMSAPI:        api("IAM_SMS_API"),
		PhoneRegion:   r.lookup("IAM_PHONE_REGION", "ET"),
	}
	if cfg.RateLimits.LoginLockAfter < cfg.RateLimits.LoginBackoffAfter {
		r.err = errors.Join(r.err, errors.New("IAM_LOGIN_LOCK_AFTER must not be below IAM_LOGIN_BACKOFF_AFTER"))
	}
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
	if err := c.Notify.validate(c.Env); err != nil {
		errs = append(errs, err)
	}
	if c.Env == EnvProduction && c.Log.Format != "json" {
		errs = append(errs, errors.New("IAM_LOG_FORMAT must be json in production"))
	}
	return errors.Join(errs...)
}

// validate checks that each chosen provider has what it needs; the values
// themselves are checked when its adapter is built.
func (n Notify) validate(env Environment) error {
	var errs []error
	need := func(name string, set bool, provider string) {
		if !set {
			errs = append(errs, fmt.Errorf("%s is required with %s", name, provider))
		}
	}
	switch n.EmailProvider {
	case ProviderNone:
	case ProviderSMTP:
		need("IAM_SMTP_URL", n.SMTPURL.IsSet(), "IAM_EMAIL_PROVIDER=smtp")
		need("IAM_EMAIL_FROM", n.EmailFrom != "", "IAM_EMAIL_PROVIDER=smtp")
	case ProviderHTTP:
		need("IAM_EMAIL_API_URL", n.EmailAPI.URL != "", "IAM_EMAIL_PROVIDER=http")
		need("IAM_EMAIL_API_KEY", n.EmailAPI.Key.IsSet(), "IAM_EMAIL_PROVIDER=http")
		need("IAM_EMAIL_FROM", n.EmailFrom != "", "IAM_EMAIL_PROVIDER=http")
	default:
		errs = append(errs, fmt.Errorf("IAM_EMAIL_PROVIDER must be smtp, http or none, got %q", n.EmailProvider))
	}
	switch n.SMSProvider {
	case ProviderNone:
	case ProviderHTTP:
		need("IAM_SMS_API_URL", n.SMSAPI.URL != "", "IAM_SMS_PROVIDER=http")
		need("IAM_SMS_API_KEY", n.SMSAPI.Key.IsSet(), "IAM_SMS_PROVIDER=http")
	case ProviderSink:
		if env != EnvDev {
			errs = append(errs, errors.New("IAM_SMS_PROVIDER=sink is for dev only"))
		}
		need("IAM_EMAIL_PROVIDER", n.EmailProvider != ProviderNone, "IAM_SMS_PROVIDER=sink")
	default:
		errs = append(errs, fmt.Errorf("IAM_SMS_PROVIDER must be http, sink or none, got %q", n.SMSProvider))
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

// rate reads a rate rule "N/duration" (1 s to 24 h windows).
func (r *reader) rate(name string, fallback RateRule) RateRule {
	v := r.lookup(name, "")
	if v == "" {
		return fallback
	}
	n, w, ok := strings.Cut(strings.TrimSpace(v), "/")
	limit, err1 := strconv.Atoi(n)
	window, err2 := time.ParseDuration(w)
	if !ok || err1 != nil || err2 != nil || limit < 1 || window < time.Second || window > 24*time.Hour {
		r.err = errors.Join(r.err, fmt.Errorf("%s must be N/duration, e.g. 30/5m, got %q", name, v))
		return fallback
	}
	return RateRule{Limit: limit, Window: window}
}

// duration reads a duration setting with a default and inclusive bounds.
func (r *reader) duration(name string, fallback, lo, hi time.Duration) time.Duration {
	v := r.lookup(name, "")
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil || d < lo || d > hi {
		r.err = errors.Join(r.err, fmt.Errorf("%s must be a duration from %s to %s, got %q", name, lo, hi, v))
		return fallback
	}
	return d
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
