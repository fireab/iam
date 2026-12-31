package httpapi

import (
	"context"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events/webhooks"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platformadmin"
)

// Server implements the operations of the contract that are served. The
// embedded interface is nil: an operation marked implemented without a
// method here would panic, which TestServedOperationsAreImplemented prevents.
type Server struct {
	apigen.StrictServerInterface
	Onboarding *onboarding.Service
	Pool       *db.Pool
	Webhooks   *webhooks.Service
	Account    *account.Service
	Admin      *platformadmin.Service
}

// clientActor is the Service Client in audit events.
func clientActor(id uuid.UUID) audit.Actor {
	return audit.Actor{Type: audit.ActorServiceClient, ID: &id}
}

// caller is CallerFrom for a handler: authorize has put it there.
func caller(ctx context.Context) (oidcprovider.ServiceCaller, error) {
	c, ok := CallerFrom(ctx)
	if !ok {
		return c, errNoCaller
	}
	return c, nil
}
