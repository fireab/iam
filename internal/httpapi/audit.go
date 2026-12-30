package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/tenancy"
)

const (
	// exportPage is how many events of an export are in memory at once.
	exportPage = 500
	// exportPageTimeout is how long the caller may take to receive one page.
	exportPageTimeout = 30 * time.Second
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
	if q.To.IsZero() {
		q.To = time.Now()
	}
	if q.From.IsZero() {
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
func hideUnknown(e *audit.Entry, known tenancy.Known) {
	for _, a := range accountsOf(e) {
		if !known.At(**a, e.OccurredAt) {
			*a = nil
		}
	}
	if e.ActorType == audit.ActorAccount && e.ActorID == nil {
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
		out.Target.Set(struct {
			Id   nullable.Nullable[string] `json:"id"`
			Type string                    `json:"type"`
		}{nullableID(targetPrefixes[e.TargetType], e.TargetID), e.TargetType})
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

// auditExport is the file. It is sent page by page, each read in a
// transaction of its own, so neither the memory nor a database connection
// depends on its size or on how fast the caller reads.
type auditExport struct {
	ctx    context.Context
	format apigen.ExportAuditEventsParamsFormat
	first  []audit.Entry
	next   func(before int64) ([]audit.Entry, error)
}

// VisitExportAuditEventsResponse sends the file. Once it has begun, a failure
// can only be told by breaking off the answer, so that a part of the log
// never looks like the whole.
func (x auditExport) VisitExportAuditEventsResponse(w http.ResponseWriter) error {
	contentType, file := "application/json", eventFile(&jsonFile{w: w})
	if x.format == apigen.ExportAuditEventsParamsFormatCsv {
		contentType, file = "text/csv", &csvFile{w: csv.NewWriter(w)}
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="audit-events.`+string(x.format)+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if err := x.send(w, file); err != nil {
		slog.WarnContext(x.ctx, "audit export broken off", "err", err)
		panic(http.ErrAbortHandler)
	}
	return nil
}

func (x auditExport) send(w http.ResponseWriter, file eventFile) error {
	conn := http.NewResponseController(w)
	if err := file.begin(); err != nil {
		return err
	}
	for page := x.first; ; {
		// The server's write timeout is for a whole answer. A test's writer has none.
		_ = conn.SetWriteDeadline(time.Now().Add(exportPageTimeout))
		for _, e := range page {
			if err := file.event(auditEvent(e)); err != nil {
				return err
			}
		}
		if len(page) < exportPage {
			return file.end()
		}
		if err := file.flush(); err != nil {
			return err
		}
		if err := conn.Flush(); err != nil {
			return err
		}
		var err error
		if page, err = x.next(page[len(page)-1].Seq); err != nil {
			return err
		}
	}
}

// eventFile is a file format of the export.
type eventFile interface {
	begin() error
	event(apigen.AuditEvent) error
	flush() error
	end() error
}

// jsonFile is one array.
type jsonFile struct {
	w    io.Writer
	some bool
}

func (f *jsonFile) begin() error { return f.write("[") }

func (f *jsonFile) event(e apigen.AuditEvent) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	separator := "\n"
	if f.some {
		separator = ",\n"
	}
	f.some = true
	return f.write(separator + string(b))
}

func (f *jsonFile) flush() error { return nil }
func (f *jsonFile) end() error   { return f.write("\n]\n") }

func (f *jsonFile) write(s string) error {
	_, err := io.WriteString(f.w, s)
	return err
}

var csvColumns = []string{"id", "occurred_at", "tenant_id", "actor_type", "actor_id", "action", "target_type", "target_id",
	"subject_account_id", "result", "reason", "ip", "user_agent", "details"}

// csvFile has a row for each event under a row of names.
type csvFile struct{ w *csv.Writer }

func (f *csvFile) begin() error { return f.w.Write(csvColumns) }

func (f *csvFile) event(e apigen.AuditEvent) error {
	details, err := json.Marshal(e.Details)
	if err != nil {
		return err
	}
	var targetType, targetID string
	if t, err := e.Target.Get(); err == nil {
		targetType, targetID = t.Type, orEmpty(t.Id)
	}
	row := []string{e.Id, e.OccurredAt.Format(time.RFC3339Nano), orEmpty(e.TenantId), string(e.Actor.Type), orEmpty(e.Actor.Id), e.Action,
		targetType, targetID, orEmpty(e.SubjectAccountId), string(e.Result), orEmpty(e.Reason), orEmpty(e.Ip), orEmpty(e.UserAgent), string(details)}
	for i := range row {
		row[i] = plainCell(row[i])
	}
	return f.w.Write(row)
}

func (f *csvFile) flush() error {
	f.w.Flush()
	return f.w.Error()
}

func (f *csvFile) end() error { return f.flush() }

func orEmpty(v nullable.Nullable[string]) string {
	s, _ := v.Get() // null is an empty cell
	return s
}

// plainCell keeps a spreadsheet from running a cell as a formula: a caller
// chooses its own User-Agent. The quote before it makes the cell text.
func plainCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r\n", rune(s[0])) {
		return "'" + s
	}
	return s
}
