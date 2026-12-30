package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// ErrVersionConflict means the Global Profile changed since the version given.
var ErrVersionConflict = errors.New("identity: the profile has another version")

// ProfileChange is a change of the Global Profile: nil keeps a member, an
// empty string clears it (Locale cannot be cleared).
type ProfileChange struct {
	DisplayName, GivenName, FamilyName, PictureURL, Locale *string
	Version                                                int64 // the one it was made from
}

// UpdateProfile changes the Account's Global Profile in tx and audits
// account.updated with the names of the changed members, not the values: they
// are personal data, and the audit log cannot forget. Without a change nothing
// is written. ErrVersionConflict: it changed since.
func UpdateProfile(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, change ProfileChange, by audit.Actor) (Account, error) {
	acc, err := GetAccount(ctx, tx, accountID)
	if err != nil {
		return Account{}, err
	}
	if acc.Version != change.Version {
		return Account{}, ErrVersionConflict
	}
	changed := []string{}
	for _, m := range []struct {
		name string
		at   *string
		to   *string
	}{
		{"name", &acc.DisplayName, change.DisplayName}, {"given_name", &acc.GivenName, change.GivenName},
		{"family_name", &acc.FamilyName, change.FamilyName}, {"picture", &acc.PictureURL, change.PictureURL}, {"locale", &acc.Locale, change.Locale},
	} {
		if m.to != nil && *m.to != *m.at {
			*m.at, changed = *m.to, append(changed, m.name)
		}
	}
	if len(changed) == 0 {
		return acc, nil
	}
	row, err := dbgen.New(tx).UpdateProfile(ctx, dbgen.UpdateProfileParams{
		ID: accountID, Version: change.Version, Locale: acc.Locale, DisplayName: text(acc.DisplayName),
		GivenName: text(acc.GivenName), FamilyName: text(acc.FamilyName), PictureUrl: text(acc.PictureURL),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, ErrVersionConflict // since it was read above
	}
	if err != nil {
		return Account{}, fmt.Errorf("identity: update profile: %w", err)
	}
	if err := record(ctx, tx, by, "account.updated", "account", accountID, accountID, map[string]any{"changed": changed}); err != nil {
		return Account{}, err
	}
	return toAccount(row), nil
}
