package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/tenancy"
)

const (
	// exportPage is how many events of an export are in memory at once.
	exportPage = 500
	// exportPageTimeout is how long the caller may take to receive one page.
	exportPageTimeout = 30 * time.Second
	// auditReadTimeout bounds the search for a page: a filter that matches
	// little goes through the whole log.
	auditReadTimeout  = 15 * time.Second
	exportDefaultSpan = 31 * 24 * time.Hour
	exportMaxSpan     = 366 * 24 * time.Hour
)

// ListAuditEvents is the log of the caller's Tenant, newest first.
func (s *Server) ListAuditEvents(ctx context.Context, r apigen.ListAuditEventsRequestObject) (apigen.ListAuditEventsResponseObject, error) {
	p := r.Params
	limit, err := limitOf(p.Limit)
	if err != nil {
		return nil, err
	}
	f, err := auditFilterOf(p.From, p.To, p.Action, p.Actor, p.Subject, (*string)(p.Result))
	if err != nil {
		return nil, err
	}
	if p.Cursor != nil {
		if f.query.Before, err = seqCursor(*p.Cursor); err != nil {
			return nil, err
		}
	}
	rows, err := s.auditPage(ctx, f, limit+1) // one more tells whether a page follows
	if err != nil {
		return nil, err
	}
	out := apigen.ListAuditEvents200JSONResponse{Data: []apigen.AuditEvent{}, NextCursor: nullable.NewNullNullable[string]()}
	if len(rows) > limit {
		rows = rows[:limit]
		out.NextCursor = nullable.NewNullableWithValue(cursorOf(rows[limit-1].Seq))
	}
	for _, e := range rows {
		out.Data = append(out.Data, auditEvent(e))
	}
	return out, nil
}

// ExportAuditEvents sends the events the filters select as one file.
func (s *Server) ExportAuditEvents(ctx context.Context, r apigen.ExportAuditEventsRequestObject) (apigen.ExportAuditEventsResponseObject, error) {
	p := r.Params
	if p.Format != apigen.ExportAuditEventsParamsFormatCsv && p.Format != apigen.ExportAuditEventsParamsFormatJson {
		return nil, badQuery("format", "invalid_value", "Must be csv or json")
	}
	f, err := auditFilterOf(p.From, p.To, p.Action, p.Actor, p.Subject, (*string)(p.Result))
	if err != nil {
		return nil, err
	}
	q := &f.query
	if p.To == nil {
		q.To = time.Now()
	}
	if p.From == nil {
		q.From = q.To.Add(-exportDefaultSpan)
	}
	if !q.From.Before(q.To) {
		return nil, errEmptySpan // from is in the future
	}
	if q.To.Sub(q.From) > exportMaxSpan {
		return nil, badQuery("from", "invalid_value", "Must be at most 366 days before to")
	}
	// The first page is read here, so that a failure still has its own answer.
	first, err := s.auditPage(ctx, f, exportPage)
	if err != nil {
		return nil, err
	}
	return auditExport{ctx: ctx, format: p.Format, first: first, next: func(before int64) ([]audit.Entry, error) {
		f.query.Before = before
		return s.auditPage(ctx, f, exportPage)
	}}, nil
}

// auditFilter is a query whose Accounts are not looked up yet.
type auditFilter struct {
	query          audit.Query
	actor, subject uuid.UUID // Accounts; uuid.Nil: any
}

var (
	errEmptySpan  = badQuery("from", "invalid_value", "Must be before to")
	actionPattern = regexp.MustCompile(`^[a-z0-9_.]{1,100}$`)
)

func auditFilterOf(from, to *time.Time, action, actor, subject, result *string) (auditFilter, error) {
	var f auditFilter
	for name, t := range map[string]*time.Time{"from": from, "to": to} {
		if t != nil && t.IsZero() { // audit.Query would take it for no bound
			return f, badQuery(name, "invalid_value", "Must be a time after the year 1")
		}
	}
	set(&f.query.From, from)
	set(&f.query.To, to)
	if from != nil && to != nil && !from.Before(*to) {
		return f, errEmptySpan
	}
	if action != nil {
		if !actionPattern.MatchString(*action) {
			return f, badQuery("action", "invalid_format", "Must be an action such as membership.created")
		}
		f.query.Action = *action
	}
	if result != nil {
		f.query.Result = audit.Result(*result)
		if f.query.Result != audit.Success && f.query.Result != audit.Failure {
			return f, badQuery("result", "invalid_value", "Must be success or failure")
		}
	}
	var err error
	if actor != nil {
		if strings.HasPrefix(*actor, "cli_") {
			f.query.ByClient, err = pathID("cli_", *actor)
		} else {
			f.actor, err = pathID("acc_", *actor)
		}
		if err != nil || f.actor == f.query.ByClient { // the nil ID names nobody
			return f, badQuery("actor", "invalid_value", "Must be an Account or Client ID")
		}
	}
	if subject != nil {
		if f.subject, err = pathID("acc_", *subject); err != nil || f.subject == uuid.Nil {
			return f, badQuery("subject", "invalid_value", "Must be an Account ID")
		}
	}
	return f, nil
}

// auditPage reads a page of the caller's log. What the Tenant may not know
// about an Account is left out, and a filter for it finds nothing.
func (s *Server) auditPage(ctx context.Context, f auditFilter, size int) ([]audit.Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, auditReadTimeout)
	defer cancel()
	var rows []audit.Entry
	err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		q := f.query
		q.PageSize = int32(size) // #nosec G115 -- at most exportPage
		if wanted := without(uuid.Nil, f.actor, f.subject); len(wanted) > 0 {
			known, err := tenancy.KnownAccounts(ctx, tx, by.TenantID, wanted)
			if err != nil {
				return err
			}
			if f.actor != uuid.Nil {
				q.ByAccount = &audit.Mention{Account: f.actor, During: known[f.actor]}
			}
			if f.subject != uuid.Nil {
				q.About = &audit.Mention{Account: f.subject, During: known[f.subject]}
			}
		}
		var err error
		if rows, err = audit.List(ctx, tx, by.TenantID, q); err != nil {
			return err
		}
		var named []uuid.UUID
		for _, e := range rows {
			for _, a := range accountsOf(&e) {
				named = append(named, **a)
			}
		}
		known, err := tenancy.KnownAccounts(ctx, tx, by.TenantID, named)
		if err != nil {
			return err
		}
		for i := range rows {
			hideUnknown(&rows[i], known)
		}
		return nil
	})
	return rows, err
}

func without(drop uuid.UUID, ids ...uuid.UUID) []uuid.UUID {
	return slices.DeleteFunc(ids, func(id uuid.UUID) bool { return id == drop })
}

// accountsOf points at every Account ID of an event that depends on the
// Memberships. A Platform Admin acts on the Tenant from outside, and is named.
func accountsOf(e *audit.Entry) []**uuid.UUID {
	var out []**uuid.UUID
	if e.ActorType == audit.ActorAccount && e.ActorID != nil {
		out = append(out, &e.ActorID)
	}
	if e.TargetType == "account" && e.TargetID != nil {
		out = append(out, &e.TargetID)
	}
	if e.SubjectAccountID != nil {
		out = append(out, &e.SubjectAccountID)
	}
	return out
}

// hideUnknown takes out the Accounts that were not Members at the time, and
// where such a one acted, the address and browser that could tell who it was.
// These are taken out of every SMS too: it is in this log because the Tenant
// pays for it, while the caller may have reset a password with no Tenant.
func hideUnknown(e *audit.Entry, known tenancy.Known) {
	for _, a := range accountsOf(e) {
		if !known.At(**a, e.OccurredAt) {
			*a = nil
		}
	}
	if e.ActorType == audit.ActorAccount && e.ActorID == nil || e.Action == contact.ActionSMSSent {
		e.IP, e.UserAgent = nil, ""
	}
}

// targetPrefixes are the ID prefixes of the target types in a Tenant's log.
var targetPrefixes = map[string]string{
	"account": "acc_", "asset": "ast_", "attribute_definition": "atr_", "client": "cli_", "grant": "grt_",
	"invitation": "inv_", "membership": "mem_", "session": "ses_", "tenant": "ten_", "webhook": "whk_",
}

func auditEvent(e audit.Entry) apigen.AuditEvent {
	actor := "acc_"
	if e.ActorType == audit.ActorServiceClient {
		actor = "cli_"
	}
	out := apigen.AuditEvent{
		Id: "evt_" + e.ID.String(), OccurredAt: e.OccurredAt, TenantId: nullableID("ten_", e.TenantID),
		Actor:  apigen.AuditActor{Type: apigen.AuditActorType(e.ActorType), Id: nullableID(actor, e.ActorID)},
		Action: e.Action, SubjectAccountId: nullableID("acc_", e.SubjectAccountID), Result: apigen.AuditEventResult(e.Result),
		Reason: nullableText(e.Reason), UserAgent: nullableText(e.UserAgent), Ip: nullable.NewNullNullable[string](), Details: e.Details,
	}
	if e.IP != nil {
		out.Ip.Set(e.IP.String())
	}
	if out.Details == nil {
		out.Details = map[string]any{} // JSON null
	}
	out.Target.SetNull()
	if e.TargetType != "" {
		out.Target.Set(apigen.AuditTarget{Type: e.TargetType, Id: nullableID(targetPrefixes[e.TargetType], e.TargetID)})
	}
	return out
}

func nullableID(prefix string, id *uuid.UUID) nullable.Nullable[string] {
	if id == nil {
		return nullable.NewNullNullable[string]()
	}
	return nullable.NewNullableWithValue(prefix + id.String())
}

func nullableText(s string) nullable.Nullable[string] {
	if s == "" {
		return nullable.NewNullNullable[string]()
	}
	return nullable.NewNullableWithValue(s)
}

// cursorOf and seqCursor carry the place in the log. Unlike an event's ID it
// has an index, and no two events share it.
func cursorOf(seq int64) string {
	return base64.RawURLEncoding.EncodeToString(binary.BigEndian.AppendUint64(nil, uint64(seq))) // #nosec G115 -- from 1
}

func seqCursor(cursor string) (int64, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(raw) != 8 {
		return 0, errBadCursor
	}
	seq := int64(binary.BigEndian.Uint64(raw)) // #nosec G115 -- checked next
	if seq < 1 {
		return 0, errBadCursor
	}
	return seq, nil
}
