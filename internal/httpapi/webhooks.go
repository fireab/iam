package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/events/webhooks"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
)

// ListWebhooks lists the Tenant's webhook endpoints.
func (s *Server) ListWebhooks(ctx context.Context, r apigen.ListWebhooksRequestObject) (apigen.ListWebhooksResponseObject, error) {
	limit, after, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	var rows []webhooks.Endpoint
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		var err error
		rows, err = webhooks.List(ctx, tx, by.TenantID, after, int32(limit)+1) // #nosec G115 -- at most maxLimit
		return err
	}); err != nil {
		return nil, err
	}
	rows, next := page(rows, limit, func(e webhooks.Endpoint) uuid.UUID { return e.ID })
	out := apigen.ListWebhooks200JSONResponse{Data: []apigen.Webhook{}, NextCursor: next}
	for _, e := range rows {
		out.Data = append(out.Data, webhook(e))
	}
	return out, nil
}

// CreateWebhook registers an endpoint; its secret is in this answer only.
func (s *Server) CreateWebhook(ctx context.Context, r apigen.CreateWebhookRequestObject) (apigen.CreateWebhookResponseObject, error) {
	in := webhooks.Settings{URL: r.Body.Url, EventTypes: eventTypes(r.Body.EventTypes), Enabled: true}
	set(&in.Enabled, r.Body.Enabled)
	var out apigen.WebhookCreated
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		e, secret, err := s.Webhooks.Create(ctx, tx, by.TenantID, in, clientActor(by.ID))
		if err != nil {
			return webhookError(err, in)
		}
		w := webhook(e)
		out = apigen.WebhookCreated{
			Id: w.Id, Url: w.Url, EventTypes: w.EventTypes, Enabled: w.Enabled, CreatedAt: w.CreatedAt, Etag: w.Etag, Secret: secret,
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return apigen.CreateWebhook201JSONResponse{Body: out, Headers: apigen.CreateWebhook201ResponseHeaders{
		ETag: &out.Etag, Location: location("webhooks", out.Id),
	}}, nil
}

// GetWebhook returns one endpoint with its ETag.
func (s *Server) GetWebhook(ctx context.Context, r apigen.GetWebhookRequestObject) (apigen.GetWebhookResponseObject, error) {
	id, err := pathID("whk_", r.Whk)
	if err != nil {
		return nil, err
	}
	var out apigen.Webhook
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		e, err := webhooks.Get(ctx, tx, by.TenantID, id)
		out = webhook(e)
		return webhookError(err, webhooks.Settings{})
	}); err != nil {
		return nil, err
	}
	return apigen.GetWebhook200JSONResponse{Body: out, Headers: apigen.GetWebhook200ResponseHeaders{ETag: &out.Etag}}, nil
}

// UpdateWebhook changes an endpoint; its secret stays.
func (s *Server) UpdateWebhook(ctx context.Context, r apigen.UpdateWebhookRequestObject) (apigen.UpdateWebhookResponseObject, error) {
	id, err := pathID("whk_", r.Whk)
	if err != nil {
		return nil, err
	}
	b := r.Body
	if b.Url == nil && b.EventTypes == nil && b.Enabled == nil {
		return nil, errNothingToChange
	}
	var out apigen.Webhook
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		e, err := webhooks.Lock(ctx, tx, by.TenantID, id)
		if err != nil {
			return webhookError(err, webhooks.Settings{})
		}
		if err := checkTag(r.Params.IfMatch, etag(e.Version)); err != nil {
			return err
		}
		in := webhooks.Settings{URL: e.URL, EventTypes: e.EventTypes, Enabled: e.Enabled}
		set(&in.URL, b.Url)
		set(&in.Enabled, b.Enabled)
		if b.EventTypes != nil {
			in.EventTypes = eventTypes(*b.EventTypes)
		}
		e, err = s.Webhooks.Update(ctx, tx, by.TenantID, e, in, clientActor(by.ID))
		out = webhook(e)
		return webhookError(err, in)
	}); err != nil {
		return nil, err
	}
	return apigen.UpdateWebhook200JSONResponse{Body: out, Headers: apigen.UpdateWebhook200ResponseHeaders{ETag: &out.Etag}}, nil
}

// DeleteWebhook removes an endpoint with its delivery log.
func (s *Server) DeleteWebhook(ctx context.Context, r apigen.DeleteWebhookRequestObject) (apigen.DeleteWebhookResponseObject, error) {
	id, err := pathID("whk_", r.Whk)
	if err != nil {
		return nil, err
	}
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		e, err := webhooks.Lock(ctx, tx, by.TenantID, id)
		if err != nil {
			return webhookError(err, webhooks.Settings{})
		}
		return webhooks.Delete(ctx, tx, by.TenantID, e, clientActor(by.ID))
	}); err != nil {
		return nil, err
	}
	return apigen.DeleteWebhook204Response{}, nil
}

// TestWebhook queues a test event to one endpoint.
func (s *Server) TestWebhook(ctx context.Context, r apigen.TestWebhookRequestObject) (apigen.TestWebhookResponseObject, error) {
	id, err := pathID("whk_", r.Whk)
	if err != nil {
		return nil, err
	}
	var out webhooks.Delivery
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		var err error
		out, err = webhooks.Test(ctx, tx, by.TenantID, id, clientActor(by.ID))
		return webhookError(err, webhooks.Settings{})
	}); err != nil {
		return nil, err
	}
	return apigen.TestWebhook202JSONResponse(webhookDelivery(out)), nil
}

// ListWebhookDeliveries is an endpoint's delivery log, newest first.
func (s *Server) ListWebhookDeliveries(ctx context.Context, r apigen.ListWebhookDeliveriesRequestObject) (apigen.ListWebhookDeliveriesResponseObject, error) {
	id, err := pathID("whk_", r.Whk)
	if err != nil {
		return nil, err
	}
	limit, before, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	var status webhooks.Status
	if r.Params.Status != nil {
		status = webhooks.Status(*r.Params.Status)
		if !slices.Contains([]webhooks.Status{webhooks.Pending, webhooks.Delivered, webhooks.Failed}, status) {
			return nil, badQuery("status", "invalid_value", "Must be pending, delivered or failed")
		}
	}
	var rows []webhooks.Delivery
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		if _, err := webhooks.Get(ctx, tx, by.TenantID, id); err != nil {
			return webhookError(err, webhooks.Settings{})
		}
		var err error
		rows, err = webhooks.ListDeliveries(ctx, tx, by.TenantID, id, before, status, int32(limit)+1) // #nosec G115 -- at most maxLimit
		return err
	}); err != nil {
		return nil, err
	}
	rows, next := page(rows, limit, func(d webhooks.Delivery) uuid.UUID { return d.ID })
	out := apigen.ListWebhookDeliveries200JSONResponse{Data: []apigen.WebhookDelivery{}, NextCursor: next}
	for _, d := range rows {
		out.Data = append(out.Data, webhookDelivery(d))
	}
	return out, nil
}

// ReplayWebhookDelivery queues a delivery that ended once more.
func (s *Server) ReplayWebhookDelivery(ctx context.Context, r apigen.ReplayWebhookDeliveryRequestObject) (apigen.ReplayWebhookDeliveryResponseObject, error) {
	id, err := pathID("whd_", r.Whd)
	if err != nil {
		return nil, err
	}
	var out webhooks.Delivery
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		var err error
		out, err = webhooks.Replay(ctx, tx, by.TenantID, id, clientActor(by.ID))
		return webhookError(err, webhooks.Settings{})
	}); err != nil {
		return nil, err
	}
	return apigen.ReplayWebhookDelivery202JSONResponse(webhookDelivery(out)), nil
}

func eventTypes(in []apigen.WebhookEventType) []string {
	out := make([]string, len(in))
	for i, t := range in {
		out[i] = string(t)
	}
	return out
}

func webhook(e webhooks.Endpoint) apigen.Webhook {
	out := apigen.Webhook{
		Id: "whk_" + e.ID.String(), Url: e.URL, EventTypes: make([]apigen.WebhookEventType, len(e.EventTypes)),
		Enabled: e.Enabled, CreatedAt: e.CreatedAt.UTC(), Etag: etag(e.Version),
	}
	for i, t := range e.EventTypes {
		out.EventTypes[i] = apigen.WebhookEventType(t)
	}
	return out
}

func webhookDelivery(d webhooks.Delivery) apigen.WebhookDelivery {
	out := apigen.WebhookDelivery{
		Id: "whd_" + d.ID.String(), WebhookId: "whk_" + d.EndpointID.String(), EventId: "evt_" + d.EventID.String(), EventType: d.EventType,
		Status: apigen.WebhookDeliveryStatus(d.Status), Attempts: d.Attempts,
	}
	out.NextAttemptAt.SetNull()
	out.LastStatusCode.SetNull()
	out.LastError.SetNull()
	if d.NextAttemptAt != nil {
		out.NextAttemptAt = nullable.NewNullableWithValue(d.NextAttemptAt.UTC())
	}
	if d.LastStatusCode != nil {
		out.LastStatusCode = nullable.NewNullableWithValue(*d.LastStatusCode)
	}
	if d.LastError != "" {
		out.LastError = nullable.NewNullableWithValue(d.LastError)
	}
	return out
}

// webhookError answers the module's refusals; in is what the body asked for.
func webhookError(err error, in webhooks.Settings) error {
	switch {
	case errors.Is(err, webhooks.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, webhooks.ErrURL):
		return &Error{Status: http.StatusUnprocessableEntity, Code: "url_not_allowed", Title: "The IAM does not send to this URL",
			Errors: []apigen.FieldError{fieldError("/url", "not_allowed", "Must be an https URL of at most 2000 characters to a public address, without user information or fragment")}}
	case errors.Is(err, webhooks.ErrEventTypes):
		if len(in.EventTypes) == 0 {
			return invalid(fieldError("/event_types", "required", "Must have at least one event type"))
		}
		var bad []apigen.FieldError
		for i, t := range in.EventTypes {
			if !slices.Contains(webhooks.EventTypes, t) {
				bad = append(bad, fieldError(fmt.Sprintf("/event_types/%d", i), "invalid_value", "Is not an event type a webhook can receive"))
			}
		}
		return invalid(bad...)
	case errors.Is(err, webhooks.ErrTooMany):
		return &Error{Status: http.StatusConflict, Code: "limit_reached", Title: "The Tenant has as many as it can have",
			Detail: fmt.Sprintf("At most %d webhook endpoints", webhooks.MaxEndpoints)}
	case errors.Is(err, webhooks.ErrDisabled):
		return &Error{Status: http.StatusConflict, Code: "invalid_state", Title: "The endpoint is disabled"}
	case errors.Is(err, webhooks.ErrPending):
		return &Error{Status: http.StatusConflict, Code: "invalid_state", Title: "The delivery is still being tried"}
	}
	return err
}
