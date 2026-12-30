package httpapi

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/tenancy"
)

const (
	defaultLimit = 50
	maxLimit     = 200
)

// onboarder is the Service Client as the onboarding service knows it.
func onboarder(ctx context.Context) (onboarding.Caller, error) {
	c, err := caller(ctx)
	return onboarding.Caller{TenantID: c.TenantID, ClientID: c.ID, Methods: c.OnboardingMethods}, err
}

// ListInvitations lists the open and expired Invitations of the caller's Tenant.
func (s *Server) ListInvitations(ctx context.Context, r apigen.ListInvitationsRequestObject) (apigen.ListInvitationsResponseObject, error) {
	c, err := onboarder(ctx)
	if err != nil {
		return nil, err
	}
	limit, before, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	q := tenancy.InvitationQuery{Before: before, PageSize: int32(limit) + 1} // #nosec G115 -- at most maxLimit; one more tells whether a page follows
	if st := r.Params.Status; st != nil {
		if *st != apigen.ListInvitationsParamsStatusPending && *st != apigen.ListInvitationsParamsStatusExpired {
			return nil, badQuery("status", "invalid_value", "Must be pending or expired")
		}
		expired := *st == apigen.ListInvitationsParamsStatusExpired
		q.Expired = &expired
	}
	rows, err := s.Onboarding.List(ctx, c, q)
	if err != nil {
		return nil, err
	}
	rows, next := page(rows, limit, func(i tenancy.InvitationDetails) uuid.UUID { return i.ID })
	out := apigen.ListInvitations200JSONResponse{Data: []apigen.Invitation{}, NextCursor: next}
	for _, i := range rows {
		out.Data = append(out.Data, invitation(i))
	}
	return out, nil
}

// ResendInvitation has an Invitation sent again with a new link.
func (s *Server) ResendInvitation(ctx context.Context, r apigen.ResendInvitationRequestObject) (apigen.ResendInvitationResponseObject, error) {
	c, err := onboarder(ctx)
	if err != nil {
		return nil, err
	}
	id, err := pathID("inv_", r.Inv)
	if err != nil {
		return nil, err
	}
	i, err := s.Onboarding.Resend(ctx, c, id, clientActor(c.ClientID))
	if err != nil {
		return nil, invitationError(err)
	}
	return apigen.ResendInvitation202JSONResponse(invitation(i)), nil
}

// CancelInvitation removes an Invitation and its pending Membership.
func (s *Server) CancelInvitation(ctx context.Context, r apigen.CancelInvitationRequestObject) (apigen.CancelInvitationResponseObject, error) {
	c, err := onboarder(ctx)
	if err != nil {
		return nil, err
	}
	id, err := pathID("inv_", r.Inv)
	if err != nil {
		return nil, err
	}
	if err := s.Onboarding.Cancel(ctx, c, id, clientActor(c.ClientID)); err != nil {
		return nil, invitationError(err)
	}
	return apigen.CancelInvitation204Response{}, nil
}

// AcceptMyInvitation accepts an Invitation of the signed-in Account.
func (s *Server) AcceptMyInvitation(ctx context.Context, r apigen.AcceptMyInvitationRequestObject) (apigen.AcceptMyInvitationResponseObject, error) {
	c, ok := AccountFrom(ctx)
	if !ok {
		return nil, errNoCaller
	}
	id, err := pathID("inv_", r.Inv)
	if err != nil {
		return nil, err
	}
	a, err := s.Onboarding.Accept(ctx, id, c.AccountID, c.Actor)
	if err != nil {
		return nil, invitationError(err)
	}
	return apigen.AcceptMyInvitation200JSONResponse{
		Id: "mem_" + a.Membership.ID.String(), Status: apigen.MembershipStatus(a.Membership.Status), CreatedAt: a.Membership.CreatedAt.UTC(),
		Tenant: apigen.TenantSummary{Id: "ten_" + a.Tenant.ID.String(), Name: a.Tenant.Name, Slug: a.Tenant.Slug}, Roles: roleSummaries(a.Roles),
	}, nil
}

// DeclineMyInvitation declines an Invitation of the signed-in Account.
func (s *Server) DeclineMyInvitation(ctx context.Context, r apigen.DeclineMyInvitationRequestObject) (apigen.DeclineMyInvitationResponseObject, error) {
	c, ok := AccountFrom(ctx)
	if !ok {
		return nil, errNoCaller
	}
	id, err := pathID("inv_", r.Inv)
	if err != nil {
		return nil, err
	}
	if err := s.Onboarding.Decline(ctx, id, c.AccountID, c.Actor); err != nil {
		return nil, invitationError(err)
	}
	return apigen.DeclineMyInvitation204Response{}, nil
}

func invitation(i tenancy.InvitationDetails) apigen.Invitation {
	out := apigen.Invitation{
		Id: "inv_" + i.ID.String(), MembershipId: "mem_" + i.MembershipID.String(),
		Identifier:       apigen.Identifier{Kind: apigen.IdentifierKind(onboarding.KindOf(i.Channel)), Value: i.Identifier},
		OnboardingMethod: apigen.OnboardingMethod(i.Method), Status: apigen.InvitationStatusPending, Roles: roleSummaries(i.Roles),
		CreatedAt: i.CreatedAt.UTC(), ExpiresAt: i.ExpiresAt.UTC(),
	}
	if i.Expired {
		out.Status = apigen.InvitationStatusExpired
	}
	out.LastSentAt.SetNull()
	if i.LastSentAt != nil {
		out.LastSentAt.Set(i.LastSentAt.UTC())
	}
	return out
}

func roleSummaries(roles []tenancy.RoleRef) []apigen.RoleSummary {
	out := make([]apigen.RoleSummary, len(roles))
	for i, r := range roles {
		out[i] = apigen.RoleSummary{Id: "rol_" + r.ID.String(), ClientId: "cli_" + r.ClientID.String(), Name: r.Name}
	}
	return out
}

func invitationError(err error) error {
	switch {
	case errors.Is(err, tenancy.ErrInvitationNotFound):
		return ErrNotFound
	case errors.Is(err, tenancy.ErrInvitationClosed):
		return &Error{Status: http.StatusConflict, Code: "invitation_expired", Title: "The Invitation is no longer open"}
	case errors.Is(err, tenancy.ErrResendLimit):
		return &Error{Status: http.StatusTooManyRequests, Code: "resend_limit_reached", Title: "The Invitation was sent too often today",
			Detail: "The Tenant Policy limits it (onboarding.resend_limit_per_day)", RetryAfter: untilTomorrow(time.Now())}
	}
	return err
}

// untilTomorrow is how long the UTC day of now still lasts.
func untilTomorrow(now time.Time) time.Duration {
	return now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour).Sub(now)
}

// pathID reads an ID like inv_<uuid> from the path. One that cannot be an ID
// is not found, like any other that does not exist.
func pathID(prefix, raw string) (uuid.UUID, error) {
	id, ok := strings.CutPrefix(raw, prefix)
	u, err := uuid.Parse(id)
	if !ok || err != nil || u.String() != id {
		return uuid.Nil, ErrNotFound
	}
	return u, nil
}

// pageOf reads the limit and cursor of a list.
func pageOf(limit *apigen.Limit, cursor *apigen.Cursor) (int, uuid.UUID, error) {
	n, err := limitOf(limit)
	if err != nil {
		return 0, uuid.Nil, err
	}
	if cursor == nil {
		return n, uuid.Nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(*cursor)
	if err == nil {
		var after uuid.UUID
		if after, err = uuid.FromBytes(raw); err == nil && after != uuid.Nil {
			return n, after, nil
		}
	}
	return 0, uuid.Nil, errBadCursor
}

var errBadCursor = badQuery("cursor", "invalid_value", "Not a valid cursor")

func limitOf(limit *apigen.Limit) (int, error) {
	n := defaultLimit
	if limit != nil {
		n = *limit
	}
	if n < 1 || n > maxLimit {
		return 0, badQuery("limit", "invalid_value", "Must be 1 to 200")
	}
	return n, nil
}

// page cuts rows, read with one more than limit, to the page and returns the
// cursor of the next one: null on the last page.
func page[T any](rows []T, limit int, id func(T) uuid.UUID) ([]T, nullable.Nullable[string]) {
	if len(rows) <= limit {
		return rows, nullable.NewNullNullable[string]()
	}
	last := id(rows[limit-1])
	return rows[:limit], nullable.NewNullableWithValue(base64.RawURLEncoding.EncodeToString(last[:]))
}

// badQuery is invalid_request for a query parameter.
func badQuery(name, code, detail string) *Error {
	e := badRequest(name + ": " + detail)
	e.Errors = []apigen.FieldError{{Parameter: &name, Code: code, Detail: detail}}
	return e
}
