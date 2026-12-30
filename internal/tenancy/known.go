package tenancy

import (
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// actionMembershipRemoved ends a Membership. Its audit event keeps the ID,
// the Account and the status that the Membership had.
const actionMembershipRemoved = "membership.removed"

// Known says when a Tenant's Members were its Members: the periods in which
// its audit log may name their Accounts to it.
type Known map[uuid.UUID][]audit.Period

// At reports whether the Tenant may know that the Account had to do with
// something that happened at t.
func (k Known) At(account uuid.UUID, t time.Time) bool {
	return slices.ContainsFunc(k[account], func(p audit.Period) bool { return p.Contains(t) })
}

// KnownAccounts returns, for each of the Accounts, the lifetime of each of
// its Memberships in the Tenant that was ever accepted, from the Invitation
// on. A Membership that is or stayed pending does not count: its Account ID
// would tell the Tenant that the person had an Account before (docs/07 §3).
//
// It goes by the time of the event and not by the status of today. Else
// inviting a former Member by another address would make that person's old
// events lose their name, and so tell whose address it is.
func KnownAccounts(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, accounts []uuid.UUID) (Known, error) {
	known := Known{}
	if len(accounts) == 0 {
		return known, nil
	}
	// The current ones first: one that ends in between is then in both lists,
	// where the other order would miss it.
	rows, err := dbgen.New(tx).ListAcceptedMemberships(ctx, dbgen.ListAcceptedMembershipsParams{TenantID: tenantID, Accounts: accounts})
	if err != nil {
		return nil, fmt.Errorf("tenancy: list accepted memberships: %w", err)
	}
	for _, r := range rows {
		known[r.AccountID] = append(known[r.AccountID], audit.Period{From: createdAt(r.ID)})
	}
	removed, err := audit.ListAbout(ctx, tx, tenantID, actionMembershipRemoved, accounts)
	if err != nil {
		return nil, fmt.Errorf("tenancy: %w", err)
	}
	for _, e := range removed {
		status, _ := e.Details["status"].(string)
		if status == "" || status == string(MembershipPending) || e.TargetID == nil || e.SubjectAccountID == nil {
			continue
		}
		known[*e.SubjectAccountID] = append(known[*e.SubjectAccountID], audit.Period{From: createdAt(*e.TargetID), To: e.OccurredAt})
	}
	return known, nil
}

// createdAt is the time in a uuid v7, which every Membership's ID is: it is
// all that is left of when a removed one began.
func createdAt(id uuid.UUID) time.Time {
	return time.UnixMilli(int64(binary.BigEndian.Uint64(id[:8]) >> 16)) // #nosec G115 -- 48 bits
}
