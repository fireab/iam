package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"

	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver "pgx" for goose
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/fireab/iam/db/migrations"
	"github.com/fireab/iam/internal/platform/config"
)

// MigrateCommands are the subcommands of `iam migrate`.
var MigrateCommands = []string{"up", "down", "status", "version"}

// Migrate runs a goose command ("up", "down", "status" or "version") with the
// embedded migrations. url is the migrator role's connection (DDL rights,
// table owner), IAM_MIGRATE_DB_URL; the application role cannot run DDL.
func Migrate(ctx context.Context, url config.Secret, command string, out io.Writer) error {
	if !url.IsSet() {
		return errors.New("migrate: IAM_MIGRATE_DB_URL (or IAM_MIGRATE_DB_URL_FILE) is required")
	}
	sqlDB, err := sql.Open("pgx", url.Reveal())
	if err != nil {
		return errors.New("migrate: invalid IAM_MIGRATE_DB_URL")
	}
	defer func() { _ = sqlDB.Close() }()
	if err := sqlDB.PingContext(ctx); err != nil {
		return fmt.Errorf("migrate: connect: %w", err)
	}

	// The advisory lock serialises concurrent `migrate` runs (e.g. two
	// deploys starting at once).
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS, goose.WithSessionLocker(locker))
	if err != nil {
		return fmt.Errorf("migrate: %w", err)
	}

	switch command {
	case "up":
		results, err := provider.Up(ctx)
		printResults(out, results)
		if err != nil {
			return fmt.Errorf("migrate up: %w", err)
		}
	case "down":
		result, err := provider.Down(ctx)
		if result != nil {
			printResults(out, []*goose.MigrationResult{result})
		}
		if err != nil {
			return fmt.Errorf("migrate down: %w", err)
		}
	case "status":
		statuses, err := provider.Status(ctx)
		if err != nil {
			return fmt.Errorf("migrate status: %w", err)
		}
		for _, s := range statuses {
			applied := "pending"
			if s.State == goose.StateApplied {
				applied = "applied " + s.AppliedAt.Format("2006-01-02 15:04:05")
			}
			_, _ = fmt.Fprintf(out, "%05d  %-40s %s\n", s.Source.Version, s.Source.Path, applied)
		}
	case "version":
		v, err := provider.GetDBVersion(ctx)
		if err != nil {
			return fmt.Errorf("migrate version: %w", err)
		}
		_, _ = fmt.Fprintln(out, v)
	default:
		return fmt.Errorf("migrate: unknown command %q (want one of %v)", command, MigrateCommands)
	}
	return nil
}

func printResults(out io.Writer, results []*goose.MigrationResult) {
	if len(results) == 0 {
		_, _ = fmt.Fprintln(out, "no migrations to run")
		return
	}
	for _, r := range results {
		_, _ = fmt.Fprintln(out, r.String())
	}
}
