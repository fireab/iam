package httpapi

import (
	"context"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/contact"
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
	Contact    *contact.Service // sends test messages; nil: none
}

// Caller is who calls a tenant operation: a Service Client with its token, or
// a Tenant Admin in the Tenant console (AsTenantAdmin). Its Tenant is the only
// one the operation touches.
type Caller struct {
	TenantID uuid.UUID
	Actor    audit.Actor // in the audit log; its ID is always set
	Scopes   []string
	// ClientID is the Service Client's row; uuid.Nil for a Tenant Admin.
	ClientID uuid.UUID
	// OnboardingMethods it may use; nil: all of the Tenant Policy's.
	OnboardingMethods []string
}

// serviceCaller is the Service Client of a verified token.
func serviceCaller(c oidcprovider.ServiceCaller) Caller {
	return Caller{TenantID: c.TenantID, Actor: audit.Actor{Type: audit.ActorServiceClient, ID: &c.ID}, Scopes: c.Scopes,
		ClientID: c.ID, OnboardingMethods: c.OnboardingMethods}
}

// onboarder is the caller as the onboarding service knows it.
func (c Caller) onboarder() onboarding.Caller {
	return onboarding.Caller{TenantID: c.TenantID, ClientID: c.ClientID, Methods: c.OnboardingMethods}
}

// caller is CallerFrom for a handler: authorize has put it there.
func caller(ctx context.Context) (Caller, error) {
	c, ok := CallerFrom(ctx)
	if !ok {
		return c, errNoCaller
	}
	return c, nil
}
