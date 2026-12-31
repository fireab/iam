package platformadmin

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

// Clients lists a page of the Platform Clients, by ID.
func (s *Service) Clients(ctx context.Context, c Caller, after uuid.UUID, limit int32) ([]clients.Client, error) {
	var out []clients.Client
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		var err error
		if out, err = clients.ListPlatform(ctx, tx, after, limit); err != nil {
			return err
		}
		return record(ctx, tx, c.Actor, "platform.clients.viewed", target{}, nil)
	})
	return out, err
}

// Client returns any Client, Tenant Clients included. clients.ErrNotFound.
func (s *Service) Client(ctx context.Context, c Caller, id uuid.UUID) (clients.Client, error) {
	return s.client(ctx, c, func(tx pgx.Tx) (clients.Client, error) { return clients.LookupByID(ctx, tx, id) })
}

// ClientByPublicID is Client by its OAuth client_id.
func (s *Service) ClientByPublicID(ctx context.Context, c Caller, clientID string) (clients.Client, error) {
	return s.client(ctx, c, func(tx pgx.Tx) (clients.Client, error) { return clients.Lookup(ctx, tx, clientID) })
}

func (s *Service) client(ctx context.Context, c Caller, find func(pgx.Tx) (clients.Client, error)) (clients.Client, error) {
	var out clients.Client
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		var err error
		if out, err = find(tx); err != nil {
			return err
		}
		return record(ctx, tx, c.Actor, "platform.clients.viewed", target{kind: "client", id: &out.ID}, nil)
	})
	return out, err
}

// CreateClient registers a Platform Client and returns its secret, if it uses
// one. *clients.ValidationError.
func (s *Service) CreateClient(ctx context.Context, c Caller, in clients.NewClient) (clients.Client, string, error) {
	in.OwnerTenantID, in.Service = nil, nil
	var out clients.Client
	var secret string
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		var err error
		out, secret, err = clients.Create(ctx, tx, in, c.Actor)
		return err
	})
	return out, secret, err
}

// UpdateClient changes a Platform Client at the given version; a Tenant Client
// is clients.ErrNotFound. ErrChanged, *clients.ValidationError. The Tenant
// Admins of the Tenants that use it are told.
func (s *Service) UpdateClient(ctx context.Context, c Caller, id uuid.UUID, version int64, ch clients.Change) (clients.Client, error) {
	return s.updateClient(ctx, c, id, version, ch, true)
}

// SetFirstParty makes a Client of any owner First-party, which needs no
// Consent, or Third-party. ErrChanged, clients.ErrNotFound,
// *clients.ValidationError.
func (s *Service) SetFirstParty(ctx context.Context, c Caller, id uuid.UUID, version int64, firstParty bool) (clients.Client, error) {
	return s.updateClient(ctx, c, id, version, clients.Change{FirstParty: &firstParty}, false)
}

func (s *Service) updateClient(ctx context.Context, c Caller, id uuid.UUID, version int64, ch clients.Change, platformOnly bool) (clients.Client, error) {
	var out clients.Client
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		cur, err := clients.Lock(ctx, tx, id)
		if err != nil {
			return err
		}
		if platformOnly && !cur.IsPlatform() {
			return clients.ErrNotFound
		}
		if cur.Version != version {
			return ErrChanged
		}
		if out, err = clients.Update(ctx, tx, cur, ch, c.Actor); err != nil || out.Version == cur.Version {
			return err
		}
		tenants, err := clients.UsedBy(ctx, tx, cur)
		if err != nil {
			return err
		}
		for _, t := range tenants {
			if err := tellAdmins(ctx, tx, t, session.NoticeTenantClientChanged, c.Actor, uuid.Nil); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// SigningKeys lists every token signing key, newest first.
func (s *Service) SigningKeys(ctx context.Context, c Caller) ([]token.KeyInfo, error) {
	var out []token.KeyInfo
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		var err error
		if out, err = s.Keys.Keys(ctx, tx); err != nil {
			return err
		}
		return record(ctx, tx, c.Actor, "platform.keys.viewed", target{}, nil)
	})
	return out, err
}

// RotateKeys makes the next key sign. token.ErrNextKeyTooNew.
func (s *Service) RotateKeys(ctx context.Context, c Caller) ([]token.KeyInfo, error) {
	var out []token.KeyInfo
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		if err := s.Keys.Rotate(ctx, tx, c.Actor); err != nil {
			return err
		}
		var err error
		out, err = s.Keys.Keys(ctx, tx)
		return err
	})
	return out, err
}

// AuditEvents returns a page of the global audit log. Reading it is audited as
// platform.audit.viewed with the filters, after the page is read.
func (s *Service) AuditEvents(ctx context.Context, c Caller, q audit.GlobalQuery) ([]audit.Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, auditReadTimeout)
	defer cancel()
	var out []audit.Entry
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		var err error
		if out, err = audit.ListAll(ctx, tx, q); err != nil {
			return err
		}
		filters := map[string]any{}
		for name, id := range map[string]uuid.UUID{"tenant": q.Tenant, "actor": q.ByAccount, "actor_client": q.ByClient, "subject": q.About} {
			if id != uuid.Nil {
				filters[name] = id
			}
		}
		if q.Action != "" {
			filters["action"] = q.Action
		}
		if q.Result != "" {
			filters["result"] = string(q.Result)
		}
		if !q.From.IsZero() {
			filters["from"] = q.From.UTC()
		}
		if !q.To.IsZero() {
			filters["to"] = q.To.UTC()
		}
		return record(ctx, tx, c.Actor, "platform.audit.viewed", target{}, map[string]any{"filters": filters})
	})
	return out, err
}
