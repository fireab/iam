// Command iam is the single Central IAM binary. One image runs every role:
//
//	iam serve     HTTP server: OIDC endpoints, htmx UIs, Management API, health
//	iam worker    background jobs: outbox, webhooks, notifications, purges
//	iam migrate   database migrations (expand/contract, see docs/11-operations.md)
//	iam admin     bootstrap: makes the first Platform Admin
//	iam health    container health check against a running server
//	iam version   build information
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/buildinfo"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/events/webhooks"
	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/notice"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/logging"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/platform/telemetry"
	"github.com/fireab/iam/internal/platformadmin"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/recovery"
	"github.com/fireab/iam/internal/seed"
	"github.com/fireab/iam/internal/server"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
	"github.com/fireab/iam/internal/web"
	"github.com/fireab/iam/internal/worker"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	go func() {
		// After the first signal, restore default handling so a second
		// Ctrl-C or SIGTERM kills the process instead of waiting for shutdown.
		<-ctx.Done()
		stop()
	}()

	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// errUsage marks errors caused by wrong command-line usage; they print the
// usage text and exit 2.
var errUsage = errors.New("usage error")

// run dispatches a subcommand and returns the process exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	var err error
	switch cmd, rest := args[0], args[1:]; cmd {
	case "serve":
		err = serve(ctx, stderr, rest)
	case "worker":
		err = runWorker(ctx, stderr, rest)
	case "migrate":
		err = migrate(ctx, stdout, stderr, rest)
	case "seed":
		err = seedDev(ctx, stdout, stderr, rest)
	case "admin":
		err = admin(ctx, stdout, stderr, rest)
	case "health":
		err = server.HealthCheck(ctx, rest)
	case "version":
		_, _ = fmt.Fprintln(stdout, buildinfo.String())
	case "help", "-h", "--help":
		printUsage(stdout)
	default:
		err = fmt.Errorf("%w: unknown command %q", errUsage, cmd)
	}

	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		_, _ = fmt.Fprintln(stderr, "iam:", err)
		printUsage(stderr)
		return 2
	default:
		_, _ = fmt.Fprintln(stderr, "iam:", err)
		return 1
	}
}

// mfaIssuer is the name authenticator apps show next to TOTP entries.
const mfaIssuer = "Central IAM"

// readinessTimeout bounds one /health/ready call across all checks.
const readinessTimeout = 2 * time.Second

// serve runs the HTTP server. It makes sure a signing key exists and loads
// it, so a wrong master key fails at startup rather than at the first login.
func serve(ctx context.Context, logOut io.Writer, args []string) error {
	return withDeps(ctx, logOut, "iam", func(cfg config.Config, deps server.Deps, infra infra) error {
		keys := token.NewKeyStore(infra.pool, infra.keyring)
		created, err := keys.EnsureActiveKey(ctx)
		if err != nil {
			return err
		}
		// The next one is published well before a rotation makes it sign.
		if err := keys.EnsureNextKey(ctx); err != nil {
			return err
		}
		signer, err := token.NewRotatingSigner(ctx, keys)
		if err != nil {
			return err
		}
		go signer.Run(ctx)
		slog.Info("signing key loaded", "kid", signer.KeyID(), "created", created, "jwks_keys", len(signer.JWKS().Keys))

		sessions := session.NewStore(infra.pool, infra.rdb)
		limiter := ratelimit.New(infra.rdb)
		deps.Metrics.Registry.MustRegister(limiter.Collectors()...)
		otps, codes, err := newContact(cfg, infra, deps, limiter)
		if err != nil {
			return err
		}
		provider, err := newProvider(cfg, infra, signer, sessions, limiter, codes)
		if err != nil {
			return err
		}
		// Password hashing runs from startup: a bad argon2 configuration fails
		// here, and the pool's metrics are exported.
		passwords, err := newPasswords(cfg, infra, deps, sessions)
		if err != nil {
			return err
		}
		csrfKey, err := infra.keyring.DeriveKey(crypto.PurposeLoginCSRF)
		if err != nil {
			return err
		}
		idKey, err := infra.keyring.DeriveKey(crypto.PurposeRateLimitIdentifier)
		if err != nil {
			return err
		}
		rl := cfg.RateLimits
		loginLimits := web.LoginLimits{
			Limiter: limiter, PerIP: rule(rl.LoginIP), Subjects: idKey,
			Failures: ratelimit.FailurePolicy{
				Window: rl.LoginFailureWindow, BackoffAfter: rl.LoginBackoffAfter, BackoffBase: time.Second,
				BackoffMax: rl.LoginBackoffMax, LockAfter: rl.LoginLockAfter, LockFor: rl.LoginLockFor,
			},
		}
		resets := recovery.New(recovery.Deps{
			Pool: infra.pool, Redis: infra.rdb, OTPs: otps, Contact: codes, Passwords: passwords, Limiter: limiter,
			Limits: recovery.Limits{PerIdentifier: rule(rl.ResetIdentifier), PerIP: rule(rl.ResetIP)},
		})
		// Codes being sent finish before the pool closes.
		defer resets.Wait()
		issuer := strings.TrimSuffix(cfg.Issuer, "/")
		passkeys, err := newPasskeys(infra, issuer)
		if err != nil {
			return err
		}
		people := onboarding.New(infra.pool, passwords, codes.Sends)
		factors := mfa.NewService(infra.pool, infra.keyring, limiter, mfaIssuer, sessions)
		admins := platformadmin.New(platformadmin.Deps{
			Pool: infra.pool, Redis: infra.rdb, Sessions: sessions, MFA: factors, Passkeys: passkeys, Keys: keys,
		})
		accounts := account.New(account.Deps{
			Pool: infra.pool, Redis: infra.rdb, Passwords: passwords, MFA: factors, Passkeys: passkeys, Contact: codes, Sessions: sessions,
			MinPassword: resets.AccountMinLength, PhoneRegion: cfg.Notify.PhoneRegion, Admins: admins,
			Attempts: account.Attempts{Limiter: limiter, Policy: loginLimits.Failures, Subjects: idKey},
		})
		operations := &httpapi.Server{Onboarding: people, Pool: infra.pool, Webhooks: webhooks.New(infra.keyring, cfg.Env == config.EnvDev), Account: accounts, Admin: admins, Contact: codes}
		login, err := web.NewLogin(web.LoginConfig{
			Requests: provider, Pool: infra.pool, Passwords: passwords,
			Sessions: sessions, MFA: factors,
			Passkeys: passkeys, Issuer: issuer, CSRFKey: csrfKey,
			Limits: loginLimits, Contact: codes, Recovery: resets, PhoneRegion: cfg.Notify.PhoneRegion,
			Invitations: people, Accounts: accounts, Admin: admins, API: operations,
		})
		if err != nil {
			return err
		}
		deps.OIDC = provider.Handler()
		deps.Login = login.Handler()
		if deps.API, err = newAPI(issuer, provider, infra, operations, login,
			httpapi.Limits{Limiter: limiter, PerClient: rule(rl.APIClient), PerAccount: rule(rl.APIAccount)}); err != nil {
			return err
		}
		return server.Run(ctx, cfg, deps, args)
	})
}

// newAPI builds the Management API: the operations of api/openapi.yaml whose
// x-status is implemented.
func newAPI(issuer string, provider *oidcprovider.Provider, in infra, operations *httpapi.Server, login *web.Login, limits httpapi.Limits) (http.Handler, error) {
	ops, err := httpapi.ContractOperations()
	if err != nil {
		return nil, err
	}
	return httpapi.NewHandler(httpapi.Config{
		Issuer: issuer, Verify: provider.VerifyServiceToken, Operations: ops,
		Server:      operations,
		Idempotency: httpapi.NewIdempotency(in.pool, in.keyring),
		Session:     login.RequestSession, CSRF: login.CheckAPICSRF, Limits: limits,
		Platform: login.PlatformSession, PlatformCSRF: login.CheckPlatformCSRF,
	})
}

// newPasskeys binds passkeys to the issuer's host and origin (docs/08 §2):
// changing the host makes every registered passkey useless.
func newPasskeys(infra infra, issuer string) (*mfa.Passkeys, error) {
	u, err := url.Parse(issuer)
	if err != nil {
		return nil, fmt.Errorf("IAM_ISSUER: %w", err)
	}
	return mfa.NewPasskeys(infra.pool, infra.rdb, mfa.PasskeyConfig{RPID: u.Hostname(), Origin: u.Scheme + "://" + u.Host, Name: mfaIssuer})
}

// admin runs "iam admin bootstrap --email <address>": it makes that Account the
// first Platform Admin and prints the link that registers its passkey
// (docs/11 §4). Nothing else makes a Platform Admin without another one.
func admin(ctx context.Context, stdout, logOut io.Writer, args []string) error {
	fs := flag.NewFlagSet("admin bootstrap", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	email := fs.String("email", "", "")
	if len(args) == 0 || args[0] != "bootstrap" {
		return fmt.Errorf("%w: admin needs the subcommand bootstrap", errUsage)
	}
	if err := fs.Parse(args[1:]); err != nil || *email == "" || fs.NArg() > 0 {
		return fmt.Errorf("%w: admin bootstrap needs --email <address> and nothing else", errUsage)
	}
	return withDeps(ctx, logOut, "iam-admin", func(cfg config.Config, _ server.Deps, infra infra) error {
		issuer := strings.TrimSuffix(cfg.Issuer, "/")
		passkeys, err := newPasskeys(infra, issuer)
		if err != nil {
			return err
		}
		link, err := platformadmin.New(platformadmin.Deps{Pool: infra.pool, Redis: infra.rdb, Passkeys: passkeys}).Bootstrap(ctx, *email)
		if err != nil {
			return err
		}
		if link == "" {
			_, err = fmt.Fprintf(stdout, "%s is a Platform Admin now and has a passkey already. Sign in here:\n%s\n", *email, issuer+web.PlatformSignInPath)
			return err
		}
		_, err = fmt.Fprintf(stdout, "Open this link within 24 hours to register the passkey. Anyone who has it can take the role until then.\n%s\n", issuer+platformadmin.SetupPath+link)
		return err
	})
}

// runWorker runs the background worker.
func runWorker(ctx context.Context, logOut io.Writer, args []string) error {
	return withDeps(ctx, logOut, "iam-worker", func(cfg config.Config, deps server.Deps, infra infra) error {
		limiter := ratelimit.New(infra.rdb)
		deps.Metrics.Registry.MustRegister(limiter.Collectors()...)
		_, codes, err := newContact(cfg, infra, deps, limiter)
		if err != nil {
			return err
		}
		return worker.Run(ctx, cfg, deps, infra.pool, infra.keyring, notice.New(codes), onboarding.NewSender(infra.pool, codes, cfg.Issuer), args)
	})
}

// withDeps builds what serve and worker share: config, logging, tracing,
// the database pool, metrics and readiness. It runs fn, then closes the pool
// and flushes traces.
// infra are the connections and keys domain wiring needs.
type infra struct {
	pool    *db.Pool
	rdb     *redis.Client
	keyring *crypto.Keyring
}

func withDeps(ctx context.Context, logOut io.Writer, service string, fn func(config.Config, server.Deps, infra) error) error {
	cfg, err := setup(logOut)
	if err != nil {
		return err
	}
	shutdownTracing, err := telemetry.SetupTracing(ctx, service, buildinfo.Version)
	if err != nil {
		return err
	}
	defer func() {
		flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shutdownTracing(flushCtx); err != nil {
			slog.Warn("tracing shutdown", "err", err)
		}
	}()

	keyring, err := crypto.LoadKeyringFile(cfg.MasterKeyFile)
	if err != nil {
		return err
	}
	if keyring.IsDev() && cfg.Env != config.EnvDev {
		return fmt.Errorf("master key file %s is a development key; refused in %s", cfg.MasterKeyFile, cfg.Env)
	}

	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	deps := server.Deps{
		Metrics:   telemetry.NewMetrics(),
		Readiness: telemetry.NewReadiness(readinessTimeout),
	}
	deps.Metrics.Registry.MustRegister(pool.Collectors()...)
	deps.Readiness.Add("postgres", pool.Ping)

	rdb, err := redis.Open(cfg.RedisURL)
	if err != nil {
		return err
	}
	defer func() { _ = rdb.Close() }()
	if err := rdb.Ping(ctx); err != nil {
		slog.Warn("redis unavailable at startup; logins in progress will fail until it returns", "err", err)
	}
	deps.Metrics.Registry.MustRegister(rdb.Collectors()...)
	deps.Readiness.AddOptional("redis", rdb.Ping)
	return fn(cfg, deps, infra{pool: pool, rdb: rdb, keyring: keyring})
}

// migrate implements `iam migrate <up|down|status|version>`.
func migrate(ctx context.Context, stdout, logOut io.Writer, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("%w: migrate needs one of %v", errUsage, db.MigrateCommands)
	}
	cfg, err := setup(logOut)
	if err != nil {
		return err
	}
	return db.Migrate(ctx, cfg.MigrateDatabaseURL, args[0], stdout)
}

// newPasswords builds the password service from the configuration.
func newPasswords(cfg config.Config, in infra, deps server.Deps, sessions identity.SessionEnder) (*identity.Passwords, error) {
	params := identity.DefaultArgon2
	params.Memory, params.Time = cfg.Passwords.Argon2MemoryKiB, cfg.Passwords.Argon2Time
	pool := identity.DefaultPool
	pool.Workers, pool.Queue = cfg.Passwords.Argon2Workers, cfg.Passwords.Argon2Queue
	hasher, err := identity.NewHasher(params, pool)
	if err != nil {
		return nil, err
	}
	var online identity.BreachChecker
	if cfg.Passwords.BreachCheck == config.BreachCheckHIBP {
		online = identity.NewHIBP()
	}
	breach := identity.NewBreachCheck(online)
	deps.Metrics.Registry.MustRegister(hasher.Collectors()...)
	deps.Metrics.Registry.MustRegister(breach.Collectors()...)
	slog.Info("password hashing ready", "argon2_memory_kib", params.Memory, "argon2_time", params.Time,
		"workers", pool.Workers, "queue", pool.Queue, "breach_check", cfg.Passwords.BreachCheck)
	return identity.NewPasswords(in.pool, hasher, breach, sessions), nil
}

// newNotifier builds the configured email and SMS providers (docs/09).
func newNotifier(cfg config.Config) (notify.Notifier, error) {
	n, dev := cfg.Notify, cfg.Env == config.EnvDev
	overHTTP := func(api config.ProviderAPI, from, defaultBody string) (*notify.HTTP, error) {
		body := api.Body
		if body == "" {
			body = defaultBody
		}
		return notify.NewHTTP(notify.HTTPConfig{URL: api.URL, Key: api.Key.Reveal(), Auth: api.Auth, From: from, Body: body, AllowPlaintext: dev})
	}
	var out notify.Notifier
	switch n.EmailProvider {
	case config.ProviderSMTP:
		smtp, err := notify.NewSMTP(notify.SMTPConfig{URL: n.SMTPURL.Reveal(), From: n.EmailFrom, AllowPlaintext: dev})
		if err != nil {
			return notify.Notifier{}, err
		}
		out.Email = smtp
	case config.ProviderHTTP:
		api, err := overHTTP(n.EmailAPI, n.EmailFrom, notify.DefaultEmailBody)
		if err != nil {
			return notify.Notifier{}, fmt.Errorf("IAM_EMAIL_API_*: %w", err)
		}
		out.Email = api
	}
	switch n.SMSProvider {
	case config.ProviderSink:
		out.SMS = notify.SMSSink{Email: out.Email}
	case config.ProviderHTTP:
		api, err := overHTTP(n.SMSAPI, n.SMSFrom, notify.DefaultSMSBody)
		if err != nil {
			return notify.Notifier{}, fmt.Errorf("IAM_SMS_API_*: %w", err)
		}
		out.SMS = api
	}
	slog.Info("notification providers", "email", n.EmailProvider, "sms", n.SMSProvider)
	return out, nil
}

// newContact builds the one-time code store and the service that sends on
// the providers.
func newContact(cfg config.Config, in infra, deps server.Deps, limiter *ratelimit.Limiter) (*identity.OTPs, *contact.Service, error) {
	if !identity.ValidRegion(cfg.Notify.PhoneRegion) {
		return nil, nil, fmt.Errorf("IAM_PHONE_REGION must be a two-letter country code such as ET, got %q", cfg.Notify.PhoneRegion)
	}
	notifier, err := newNotifier(cfg)
	if err != nil {
		return nil, nil, err
	}
	otps, err := identity.NewOTPs(in.rdb, in.keyring)
	if err != nil {
		return nil, nil, err
	}
	rl := cfg.RateLimits
	svc := contact.New(in.pool, otps, notifier, limiter, contact.Limits{
		PerNumber: rule(rl.SMSNumber), PerIP: rule(rl.SMSIP), PerCountry: rule(rl.SMSCountry),
	})
	deps.Metrics.Registry.MustRegister(svc.Collectors()...)
	return otps, svc, nil
}

// newProvider builds the OpenID Provider on the domain modules.
func newProvider(cfg config.Config, in infra, signer token.Signer, sessions *session.Store, limiter *ratelimit.Limiter, codes *contact.Service) (*oidcprovider.Provider, error) {
	registry := clients.NewRegistry(in.pool, in.rdb)
	issuer := strings.TrimSuffix(cfg.Issuer, "/")
	auth, err := clients.NewAuthenticator(registry, in.pool, issuer+oidcprovider.TokenPath, issuer)
	if err != nil {
		return nil, err
	}
	key, err := in.keyring.DeriveKey(crypto.PurposeOIDCCode)
	if err != nil {
		return nil, err
	}
	rl := cfg.RateLimits
	pc := oidcprovider.ProviderConfig{Issuer: issuer, AllowInsecure: cfg.Env == config.EnvDev,
		RateLimits: oidcprovider.RateLimits{
			Limiter: limiter, TokenIP: rule(rl.TokenIP), TokenClient: rule(rl.TokenClient),
			AuthorizeIP: rule(rl.AuthorizeIP), RevokeIP: rule(rl.RevokeIP),
			IntrospectIP: rule(rl.IntrospectIP), IntrospectClient: rule(rl.IntrospectClient),
		}}
	copy(pc.CryptoKey[:], key)
	return oidcprovider.NewProvider(pc, oidcprovider.NewStorage(oidcprovider.StorageDeps{
		Sends: codes.Sends,
		Pool:  in.pool, Redis: in.rdb, Registry: registry, Auth: auth, Signer: signer, Sessions: sessions,
		JWKS: token.NewJWKSCache(token.NewKeyStore(in.pool, in.keyring), in.rdb),
	}))
}

// seedDev implements `iam seed [--reset-secret] [--conformance REDIRECT_URI] [--api-tests] [--ui-tests]`:
// the development Tenant and sample Clients and, with --conformance, the
// OpenID conformance suite's Clients and Account, whose secrets are then the
// only output on stdout, as one JSON document (the rest goes to stderr). With
// --api-tests or --ui-tests it creates only what the Postman API tests or the
// browser tests use, and prints that the same way.
func seedDev(ctx context.Context, stdout, logOut io.Writer, args []string) error {
	fs := flag.NewFlagSet("seed", flag.ContinueOnError)
	fs.SetOutput(logOut)
	reset := fs.Bool("reset-secret", false, "give existing seeded secret Clients a new secret")
	conformance := fs.String("conformance", "", "also create the conformance suite's Clients for this redirect URI and print their secrets as JSON")
	apiTests := fs.Bool("api-tests", false, "create new Tenants and Clients for the API tests in api/postman and print their variables as JSON")
	uiTests := fs.Bool("ui-tests", false, "create new Tenants, Clients and Accounts for the browser tests in test/ui and print them as JSON")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *apiTests && *uiTests || (*apiTests || *uiTests) && (*reset || *conformance != "") {
		return fmt.Errorf("%w: seed takes only --reset-secret and --conformance REDIRECT_URI, or --api-tests, or --ui-tests", errUsage)
	}
	cfg, err := setup(logOut)
	if err != nil {
		return err
	}
	if cfg.Env != config.EnvDev {
		return fmt.Errorf("seed creates development data and runs only with IAM_ENV=dev (got %s)", cfg.Env)
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if *apiTests {
		variables, err := seed.APITests(ctx, pool)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(variables)
	}
	if *uiTests {
		data, err := seed.UITests(ctx, pool)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(data) // #nosec G117 -- printing these throwaway secrets is the point of --ui-tests
	}
	if *conformance == "" {
		return seed.Run(ctx, pool, stdout, *reset)
	}
	// The dev Clients' secrets are not needed here: keep them out of logs.
	if err := seed.Run(ctx, pool, io.Discard, false); err != nil {
		return err
	}
	secrets, err := seed.Conformance(ctx, pool, *conformance)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(secrets) // #nosec G117 -- printing these throwaway secrets is the point of --conformance
}

// setup loads the configuration and installs the process logger as the slog
// default. Long-running commands call it; one-shot commands don't need it.
func setup(logOut io.Writer) (config.Config, error) {
	cfg, err := config.Load()
	if err != nil {
		return config.Config{}, err
	}
	logger, err := logging.New(logOut, cfg.Log.Format, cfg.Log.Level)
	if err != nil {
		return config.Config{}, err
	}
	slog.SetDefault(logger.With("service", "iam", "version", buildinfo.Version))
	slog.Info("configuration loaded", "env", cfg.Env, "issuer", cfg.Issuer,
		"database_configured", cfg.DatabaseURL.IsSet(),
		"redis_configured", cfg.RedisURL.IsSet())
	return cfg, nil
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage: iam <command> [flags]

Commands:
  serve     run the HTTP server
  worker    run background jobs
  migrate   run database migrations
  seed      create the dev Tenant and sample Clients (IAM_ENV=dev only;
            --reset-secret prints a new secret for sample-web,
            --conformance, --api-tests and --ui-tests create what
            those tests need)
  admin     bootstrap --email <address> makes the first Platform Admin and
            prints the link that registers the passkey
  health    check a running server's health endpoint
  version   print build information
`)
}

// rule converts a configured rate rule.
func rule(r config.RateRule) ratelimit.Rule { return ratelimit.Rule{Limit: r.Limit, Window: r.Window} }
