package web

import (
	"strconv"

	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/events/webhooks"
	"github.com/fireab/iam/internal/httpapi/apigen"
)

// Webhooks.

type webhooksData struct {
	Rows   []apigen.Webhook
	Events []string
}

func (l *Login) showWebhooks(v tenantConsoleView, f tenantFault) {
	rows, err := everyRow(func(limit int, cursor *string) ([]apigen.Webhook, nullable.Nullable[string], error) {
		page, err := answer[apigen.ListWebhooks200JSONResponse](l.cfg.API.ListWebhooks(v.r.Context(),
			apigen.ListWebhooksRequestObject{Params: apigen.ListWebhooksParams{Limit: &limit, Cursor: cursor}}))
		return page.Data, page.NextCursor, err
	})
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	l.tenantSection(v, tenantWebhooks, "webhooks", "console.nav.webhooks", f, webhooksData{Rows: rows, Events: webhooks.EventTypes})
}

func (l *Login) webhookCreate(v tenantConsoleView) (string, error) {
	out, err := answer[apigen.CreateWebhook201JSONResponse](l.cfg.API.CreateWebhook(v.r.Context(), apigen.CreateWebhookRequestObject{
		Body: &apigen.WebhookCreate{Url: v.text("url"), EventTypes: choices[apigen.WebhookEventType](v, "event_types")}}))
	if err != nil {
		return "", err
	}
	l.showSecret(v, tenantWebhooks, "console.webhook.created", clientSecretData{Name: out.Body.Url, Secret: out.Body.Secret, Webhook: true, Back: v.url(tenantWebhooks, out.Body.Id)})
	return "", nil
}

type deliveryRow struct {
	apigen.WebhookDelivery
	Code, Problem, NextTry string
	Ended                  bool
}

type webhookData struct {
	apigen.Webhook
	Types      []string // it receives
	Events     []string
	Status     string // the filter
	Deliveries []deliveryRow
	Next       string
}

func (l *Login) showWebhook(v tenantConsoleView, f tenantFault) {
	ctx := v.r.Context()
	hook, err := answer[apigen.GetWebhook200JSONResponse](l.cfg.API.GetWebhook(ctx, apigen.GetWebhookRequestObject{Whk: v.id()}))
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	d := webhookData{Webhook: hook.Body, Events: webhooks.EventTypes, Status: v.r.URL.Query().Get("status")}
	for _, t := range hook.Body.EventTypes {
		d.Types = append(d.Types, string(t))
	}
	limit := tenantPageSize
	p := apigen.ListWebhookDeliveriesParams{Limit: &limit, Cursor: v.cursor()}
	if d.Status != "" {
		status := apigen.ListWebhookDeliveriesParamsStatus(d.Status)
		p.Status = &status
	}
	page, err := answer[apigen.ListWebhookDeliveries200JSONResponse](l.cfg.API.ListWebhookDeliveries(ctx, apigen.ListWebhookDeliveriesRequestObject{Whk: v.id(), Params: p}))
	show := func(v tenantConsoleView, f tenantFault) {
		l.tenantSection(v, tenantWebhooks, "webhook", "console.webhook.title", f, d)
	}
	if err != nil {
		l.tenantRefused(v, err, show)
		return
	}
	for _, one := range page.Data {
		row := deliveryRow{WebhookDelivery: one, Ended: one.Status != "pending"}
		if code, err := one.LastStatusCode.Get(); err == nil {
			row.Code = strconv.Itoa(code)
		}
		if at, err := one.NextAttemptAt.Get(); err == nil {
			row.NextTry = shownTime(v.lc, at)
		}
		row.Problem, _ = one.LastError.Get() // null is empty
		d.Deliveries = append(d.Deliveries, row)
	}
	d.Next = v.nextPage(page.NextCursor)
	show(v, f)
}

func (v tenantConsoleView) webhookDone(what string) string {
	return v.url(tenantWebhooks, v.id()) + "?done=" + what
}

func (l *Login) webhookUpdate(v tenantConsoleView) (string, error) {
	address, events, enabled := v.text("url"), choices[apigen.WebhookEventType](v, "event_types"), v.checked("enabled")
	_, err := l.cfg.API.UpdateWebhook(v.r.Context(), apigen.UpdateWebhookRequestObject{Whk: v.id(), Params: apigen.UpdateWebhookParams{IfMatch: v.etag()},
		Body: &apigen.WebhookUpdate{Url: &address, EventTypes: &events, Enabled: &enabled}})
	return v.webhookDone("saved"), err
}

func (l *Login) webhookDelete(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.DeleteWebhook(v.r.Context(), apigen.DeleteWebhookRequestObject{Whk: v.id()})
	return v.url(tenantWebhooks) + "?done=deleted", err
}

func (l *Login) webhookTest(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.TestWebhook(v.r.Context(), apigen.TestWebhookRequestObject{Whk: v.id()})
	return v.webhookDone("webhook_tested"), err
}

func (l *Login) webhookReplay(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.ReplayWebhookDelivery(v.r.Context(), apigen.ReplayWebhookDeliveryRequestObject{Whd: v.text("delivery")})
	return v.webhookDone("replayed"), err
}
