package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// MinServerVersion is the oldest PostgreSQL the IAM supports (16.0).
const MinServerVersion = 160000

// Scope is the row-level-security scope of a transaction
// (docs/05-data-model.md §3).
type Scope string

// The RLS scopes. ScopePlatform is only for Platform console and worker code
// paths, which are audited.
const (
	ScopeTenant   Scope = "tenant"
	ScopeAccount  Scope = "account"
	ScopePlatform Scope = "platform"
)

// Pool is the application's PostgreSQL connection pool.
type Pool struct {
	pool *pgxpool.Pool
}

// Open connects to PostgreSQL and checks the server version. Errors never
// include the password; connection errors can name the user, database and
// host. Connect as the application role, never the table owner or a
// superuser: RLS does not apply to them (docs/05-data-model.md §3).
func Open(ctx context.Context, url config.Secret) (*Pool, error) {
	if !url.IsSet() {
		return nil, errors.New("database: IAM_DB_URL (or IAM_DB_URL_FILE) is required")
	}
	cfg, err := pgxpool.ParseConfig(url.Reveal())
	if err != nil {
		// pgx parse errors can echo the input; never pass them on.
		return nil, errors.New("database: invalid IAM_DB_URL")
	}
	// A scheduled job holds one connection for its lock and a second for its
	// work; with fewer, a worker could wait for itself.
	cfg.MaxConns = max(cfg.MaxConns, 4)
	cfg.MaxConnLifetime = time.Hour
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second
	cfg.ConnConfig.RuntimeParams["application_name"] = "iam"

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("database: create pool: %w", err)
	}
	p := &Pool{pool: pool}
	if err := p.checkServer(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return p, nil
}

func (p *Pool) checkServer(ctx context.Context) error {
	v, err := dbgen.New(p.pool).ServerVersionNum(ctx)
	if err != nil {
		return fmt.Errorf("database: connect: %w", err)
	}
	if v < MinServerVersion {
		return fmt.Errorf("database: PostgreSQL %d is too old, need 16 or newer", v)
	}
	return nil
}

// At is t as a query parameter.
func At(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

// Ping is the readiness check.
func (p *Pool) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }

// Close closes every connection.
func (p *Pool) Close() { p.pool.Close() }

// Stats exposes pool statistics for metrics.
func (p *Pool) Stats() *pgxpool.Stat { return p.pool.Stat() }

// InTenantTx runs fn in a transaction whose RLS scope is the given Tenant:
// tenant-scoped tables show and accept only that Tenant's rows.
func (p *Pool) InTenantTx(ctx context.Context, tenantID uuid.UUID, fn func(pgx.Tx) error) error {
	if tenantID == uuid.Nil {
		return errors.New("database: tenant transaction needs a tenant ID")
	}
	return p.inTx(ctx, ScopeTenant, tenantID.String(), fn)
}

// InAccountTx runs fn with the account scope (account portal, login). RLS
// lets it see every Tenant's rows; callers must limit queries to the signed-in
// Account.
func (p *Pool) InAccountTx(ctx context.Context, fn func(pgx.Tx) error) error {
	return p.inTx(ctx, ScopeAccount, "", fn)
}

// InPlatformTx runs fn with the platform scope (Platform console, worker).
// Callers must audit what they do.
func (p *Pool) InPlatformTx(ctx context.Context, fn func(pgx.Tx) error) error {
	return p.inTx(ctx, ScopePlatform, "", fn)
}

// WithinAccountScope runs fn in a savepoint of tx, a transaction of any
// scope, under the account scope, and then returns to tx's own. It is for the
// one step of a Tenant's request that writes what no Tenant owns: a new
// Account (docs/04 F7). An error of fn undoes only what fn did, and leaves tx
// usable.
func WithinAccountScope(ctx context.Context, tx pgx.Tx, fn func(pgx.Tx) error) error {
	before, err := dbgen.New(tx).CurrentScope(ctx)
	if err != nil {
		return fmt.Errorf("database: read scope: %w", err)
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return fmt.Errorf("database: savepoint: %w", err)
	}
	// Rolling back also restores the scope: SET LOCAL ends with its savepoint.
	defer func() { _ = sp.Rollback(context.WithoutCancel(ctx)) }()
	if err := setScope(ctx, sp, ScopeAccount, ""); err != nil {
		return err
	}
	if err := fn(sp); err != nil {
		return err
	}
	if err := setScope(ctx, sp, Scope(before.Scope), before.TenantID); err != nil {
		return err
	}
	if err := sp.Commit(ctx); err != nil {
		return fmt.Errorf("database: release savepoint: %w", err)
	}
	return nil
}

func setScope(ctx context.Context, tx pgx.Tx, scope Scope, tenantID string) error {
	if _, err := tx.Exec(ctx,
		"SELECT set_config('app.scope', $1, true), set_config('app.tenant_id', $2, true)", string(scope), tenantID,
	); err != nil {
		return fmt.Errorf("database: set scope: %w", err)
	}
	return nil
}

// inTx sets the scope with set_config(..., true), the parameterised form of
// SET LOCAL, so the values only live for this transaction and are never
// spliced into SQL text. fn's error rolls the transaction back.
func (p *Pool) inTx(ctx context.Context, scope Scope, tenantID string, fn func(pgx.Tx) error) (err error) {
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("database: begin: %w", err)
	}
	// Always roll back on exit: a no-op after Commit, and it also releases the
	// connection when fn panics.
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	if err = setScope(ctx, tx, scope, tenantID); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("database: commit: %w", err)
	}
	return nil
}
