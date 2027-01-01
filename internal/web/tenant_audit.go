package web

import (
	"encoding/json"
	"maps"
	"net/url"
	"strings"

	"github.com/nicksnyder/go-i18n/v2/i18n"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/locale"
)

// The audit log of the Tenant.

type tenantAuditData struct {
	Actor, Subject, Action, Result, From, To string // the filters, as typed
	Rows                                     []auditRow
	Next                                     string
	CSV, JSON                                string // the same events as a file
}

// auditParams are the filters of the address, the last day included.
func (v tenantConsoleView) auditParams() (apigen.ListAuditEventsParams, bool) {
	limit := tenantPageSize
	p := apigen.ListAuditEventsParams{Limit: &limit, Cursor: v.cursor(), Action: v.filter("action"), Actor: v.filter("actor"), Subject: v.filter("subject")}
	if s := v.filter("result"); s != nil {
		result := apigen.ListAuditEventsParamsResult(*s)
		p.Result = &result
	}
	from, okFrom := day(v.r.URL.Query().Get("from"))
	to, okTo := day(v.r.URL.Query().Get("to"))
	if !from.IsZero() {
		p.From = &from
	}
	if !to.IsZero() {
		to = to.AddDate(0, 0, 1)
		p.To = &to
	}
	return p, okFrom && okTo
}

func (l *Login) showTenantAudit(v tenantConsoleView, f tenantFault) {
	q := v.r.URL.Query()
	d := tenantAuditData{Actor: q.Get("actor"), Subject: q.Get("subject"), Action: q.Get("action"), Result: q.Get("result"), From: q.Get("from"), To: q.Get("to")}
	file := func(format string) string {
		out := maps.Clone(q)
		out.Del("cursor")
		out.Set("format", format)
		return v.url(tenantAudit, "export") + "?" + out.Encode()
	}
	d.CSV, d.JSON = file("csv"), file("json")
	show := func(v tenantConsoleView, f tenantFault) {
		l.tenantSection(v, tenantAudit, "audit", "console.nav.audit", f, d)
	}
	p, ok := v.auditParams()
	if !ok {
		show(v, tenantFault{Text: msg(v.lc, "platform.error.filter", nil)})
		return
	}
	page, err := answer[apigen.ListAuditEvents200JSONResponse](l.cfg.API.ListAuditEvents(v.r.Context(), apigen.ListAuditEventsRequestObject{Params: p}))
	if err != nil {
		l.tenantRefused(v, err, show)
		return
	}
	for _, e := range page.Data {
		d.Rows = append(d.Rows, tenantAuditRow(v.lc, e))
	}
	d.Next = v.nextPage(page.NextCursor)
	show(v, f)
}

func tenantAuditRow(lc *i18n.Localizer, e apigen.AuditEvent) auditRow {
	text := func(n nullable.Nullable[string]) string {
		s, _ := n.Get() // null is empty
		return s
	}
	out := auditRow{At: locale.Second(langOf(lc), e.OccurredAt), Action: e.Action, Actor: strings.TrimSpace(string(e.Actor.Type) + " " + text(e.Actor.Id)),
		Subject: text(e.SubjectAccountId), Reason: text(e.Reason), IP: text(e.Ip), Failed: e.Result == "failure"}
	if t, err := e.Target.Get(); err == nil {
		out.Target = strings.TrimSpace(t.Type + " " + text(t.Id))
	}
	if len(e.Details) > 0 {
		if raw, err := json.Marshal(e.Details); err == nil {
			out.Details = string(raw)
		}
	}
	return out
}

// tenantAuditExport sends the events the filters select as a file.
func (l *Login) tenantAuditExport(v tenantConsoleView, _ tenantFault) {
	p, ok := v.auditParams()
	if !ok {
		seeOther(v.w, v.r, l.origin+v.url(tenantAudit)+"?"+url.Values{"from": {v.r.URL.Query().Get("from")}, "to": {v.r.URL.Query().Get("to")}}.Encode())
		return
	}
	out, err := l.cfg.API.ExportAuditEvents(v.r.Context(), apigen.ExportAuditEventsRequestObject{Params: apigen.ExportAuditEventsParams{
		Format: apigen.ExportAuditEventsParamsFormat(v.r.URL.Query().Get("format")), From: p.From, To: p.To, Action: p.Action, Actor: p.Actor, Subject: p.Subject,
		Result: (*apigen.ExportAuditEventsParamsResult)(p.Result)}})
	if err == nil {
		err = out.VisitExportAuditEventsResponse(v.w)
	}
	if err != nil {
		l.tenantRefused(v, err, l.showTenantAudit)
	}
}
