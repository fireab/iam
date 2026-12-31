package oidcprovider

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/stepup"
	"github.com/fireab/iam/internal/tenancy"
)

// consoleTouch is how old a session's last use may get before a request of the
// Tenant console records a new one, so that not every page writes.
const consoleTouch = time.Minute

// EnterConsole decides whether the IAM Session may work in the Tenant console
// of a Tenant: the Tenant Policy applies to its Tenant Admins as at a sign-in
// with a Client (docs/06 §4), on every request. The step is what the session
// needs first; without one the session was used in the Tenant now.
// session.ErrNotFound if the session has ended.
func (p *Provider) EnterConsole(ctx context.Context, sess session.Session, tenantID uuid.UUID) (stepup.Step, bool, error) {
	pol, err := p.storage.policies.Effective(ctx, tenantID, uuid.Nil) // no Client, so no Client Policy
	if err != nil {
		return stepup.Step{}, false, fmt.Errorf("oidcprovider: effective policy: %w", err)
	}
	in := p.sessionInput(sess, pol)
	in.RequestStart = in.Now
	// Not only Grants: a session may have opened nothing but the console.
	var m tenancy.Membership
	if err := p.storage.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		m, err = tenancy.GetMembership(ctx, tx, tenantID, sess.AccountID)
		return err
	}); err != nil {
		return stepup.Step{}, false, err
	}
	in.RevokedInTenant = m.SessionsRevokedAt
	if err := p.accountInput(ctx, &in, sess.AccountID, sess); err != nil {
		return stepup.Step{}, false, err
	}
	// A second factor the Account has is always asked for: whoever learned
	// only the password must not run the Tenant (as in the account portal).
	in.MFAPending = true
	step, need := stepup.Evaluate(in)
	idle, absolute := pol.Session.Lifetimes()
	touch := consoleTouch
	if idle > 0 { // a short timeout must not run out while the console is used
		touch = min(touch, idle/4)
	}
	if need || time.Since(sess.LastSeen) < touch {
		return step, need, nil
	}
	_, err = p.storage.sessions.Touch(ctx, sess.ID, session.Timeouts{Idle: idle, Absolute: absolute})
	return step, false, err
}
