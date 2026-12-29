// Package webhooks sends a Tenant's events to the endpoints it registered
// (docs/03 §9): signed, at least once, retried for a day, and kept in a
// delivery log from which they can be sent again.
package webhooks

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/safehttp"
)

// EventTest is the event Test sends. No endpoint subscribes to it.
const EventTest = "webhook.test"

// EventTypes are the events an endpoint can subscribe to: those that belong
// to one Tenant. What happens to an Account as a whole (a sign-in, a changed
// password, a new factor) belongs to none, and telling every Tenant of the
// person would show each what they do elsewhere (docs/03 §9).
var EventTypes = []string{
	"client.created", "client.deleted", "client.disabled", "client.secret_reset", "client.updated",
	"consent.given", "consent.withdrawn",
	"grant.revoked",
	"membership.created", "membership.invited", "membership.removed", "membership.suspended", "membership.updated",
	"role.assigned", "role.deleted", "role.unassigned",
	"security.refresh_reuse_detected",
	"tenant.suspended",
}

const (
	// MaxEndpoints bounds what one event of a Tenant is multiplied by.
	MaxEndpoints = 20
	maxURL       = 2000
)

var (
	// ErrNotFound is for an endpoint or delivery the Tenant does not have.
	ErrNotFound = errors.New("webhooks: not found")
	// ErrTooMany is for a Tenant that has MaxEndpoints already.
	ErrTooMany = errors.New("webhooks: too many endpoints")
	// ErrURL is for a URL the IAM will not send to.
	ErrURL = errors.New("webhooks: url not allowed")
	// ErrDisabled is for sending to a disabled endpoint.
	ErrDisabled = errors.New("webhooks: the endpoint is disabled")
	// ErrPending is for replaying a delivery that is still being tried.
	ErrPending = errors.New("webhooks: the delivery is pending")
)

// EventTypesError is for event types an endpoint cannot subscribe to.
type EventTypesError struct {
	Unknown []int // where in the Settings' EventTypes; none if that is empty
}

func (*EventTypesError) Error() string { return "webhooks: event types not valid" }

// Endpoint is where a Tenant receives events. It never holds the secret.
type Endpoint struct {
	ID         uuid.UUID
	URL        string
	EventTypes []string // sorted
	Enabled    bool
	Version    int64
	CreatedAt  time.Time
}

func endpoint(r dbgen.WebhookEndpoint) Endpoint {
	return Endpoint{ID: r.ID, URL: r.Url, EventTypes: r.EventTypes, Enabled: r.Enabled, Version: r.Version, CreatedAt: r.CreatedAt.Time}
}

// Settings are what a Tenant chooses for an endpoint.
type Settings struct {
	URL        string
	EventTypes []string
	Enabled    bool
}

// Service manages endpoints. Every method runs in tx, scoped to the Tenant.
type Service struct {
	keyring *crypto.Keyring
	dev     bool
}

// New returns a Service that seals secrets with keyring. dev also allows
// plain http to loopback, for a receiver on the developer's machine.
func New(keyring *crypto.Keyring, dev bool) *Service { return &Service{keyring: keyring, dev: dev} }

func (s *Service) checkURL(raw string) error {
	if len(raw) > maxURL || safehttp.CheckURL(raw, s.dev) != nil {
		return ErrURL
	}
	return nil
}

// checkEventTypes returns the types sorted, each once.
func checkEventTypes(types []string) ([]string, error) {
	var unknown []int
	for i, t := range types {
		if !slices.Contains(EventTypes, t) {
			unknown = append(unknown, i)
		}
	}
	if len(types) == 0 || len(unknown) > 0 {
		return nil, &EventTypesError{Unknown: unknown}
	}
	return slices.Compact(slices.Sorted(slices.Values(types))), nil
}

// Create registers an endpoint and returns its signing secret, this once.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, in Settings, by audit.Actor) (Endpoint, string, error) {
	if err := s.checkURL(in.URL); err != nil {
		return Endpoint{}, "", err
	}
	var err error
	if in.EventTypes, err = checkEventTypes(in.EventTypes); err != nil {
		return Endpoint{}, "", err
	}
	q := dbgen.New(tx)
	if err := q.LockWebhookEndpoints(ctx, "webhook_endpoints:"+tenantID.String()); err != nil {
		return Endpoint{}, "", fmt.Errorf("webhooks: lock: %w", err)
	}
	n, err := q.CountWebhookEndpoints(ctx, tenantID)
	if err != nil {
		return Endpoint{}, "", fmt.Errorf("webhooks: count: %w", err)
	}
	if n >= MaxEndpoints {
		return Endpoint{}, "", ErrTooMany
	}
	id := uuid.Must(uuid.NewV7())
	secret := newSecret()
	sealed, version, err := s.keyring.Seal([]byte(secret), secretAAD(id))
	if err != nil {
		return Endpoint{}, "", fmt.Errorf("webhooks: seal secret: %w", err)
	}
	row, err := q.InsertWebhookEndpoint(ctx, dbgen.InsertWebhookEndpointParams{
		ID: id, TenantID: tenantID, Url: in.URL, EventTypes: in.EventTypes, Enabled: in.Enabled,
		SecretEnc: sealed, KeyVersion: int32(version), // #nosec G115 -- at most MaxKeyVersion
	})
	if err != nil {
		return Endpoint{}, "", fmt.Errorf("webhooks: insert: %w", err)
	}
	e := endpoint(row)
	return e, secret, record(ctx, tx, tenantID, "webhook.created", e.ID, settingsDetails(e), by)
}

// newSecret returns 256 random bits. The whole text, prefix included, is the
// HMAC key.
func newSecret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	return "whsec_" + base64.RawURLEncoding.EncodeToString(b)
}

func secretAAD(endpointID uuid.UUID) []byte { return []byte("webhook_secret:" + endpointID.String()) }

// List lists the Tenant's endpoints after an ID, oldest first.
func List(ctx context.Context, tx pgx.Tx, tenantID, after uuid.UUID, limit int32) ([]Endpoint, error) {
	rows, err := dbgen.New(tx).ListWebhookEndpoints(ctx, dbgen.ListWebhookEndpointsParams{TenantID: tenantID, After: after, PageSize: limit})
	if err != nil {
		return nil, fmt.Errorf("webhooks: list: %w", err)
	}
	out := make([]Endpoint, len(rows))
	for i, r := range rows {
		out[i] = endpoint(r)
	}
	return out, nil
}

func found(r dbgen.WebhookEndpoint, err error) (Endpoint, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		return Endpoint{}, ErrNotFound
	}
	if err != nil {
		return Endpoint{}, fmt.Errorf("webhooks: get: %w", err)
	}
	return endpoint(r), nil
}

// Get returns one endpoint of the Tenant.
func Get(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (Endpoint, error) {
	return found(dbgen.New(tx).GetWebhookEndpoint(ctx, dbgen.GetWebhookEndpointParams{ID: id, TenantID: tenantID}))
}

// Lock is Get for a change: it holds the endpoint until tx ends.
func Lock(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (Endpoint, error) {
	return found(dbgen.New(tx).LockWebhookEndpoint(ctx, dbgen.LockWebhookEndpointParams{ID: id, TenantID: tenantID}))
}

// Update gives the endpoint e, locked by tx, new settings. A change that
// changes nothing is not audited and keeps the version.
func (s *Service) Update(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, e Endpoint, in Settings, by audit.Actor) (Endpoint, error) {
	if in.URL != e.URL || in.Enabled { // one that is no longer allowed can still be disabled
		if err := s.checkURL(in.URL); err != nil {
			return Endpoint{}, err
		}
	}
	var err error
	if in.EventTypes, err = checkEventTypes(in.EventTypes); err != nil {
		return Endpoint{}, err
	}
	if in.URL == e.URL && in.Enabled == e.Enabled && slices.Equal(in.EventTypes, e.EventTypes) {
		return e, nil
	}
	row, err := dbgen.New(tx).UpdateWebhookEndpoint(ctx, dbgen.UpdateWebhookEndpointParams{
		ID: e.ID, TenantID: tenantID, Url: in.URL, EventTypes: in.EventTypes, Enabled: in.Enabled,
	})
	if err != nil {
		return Endpoint{}, fmt.Errorf("webhooks: update: %w", err)
	}
	now := endpoint(row)
	details := settingsDetails(now)
	details["url_changed"] = now.URL != e.URL // the host alone may not show it
	return now, record(ctx, tx, tenantID, "webhook.updated", e.ID, details, by)
}

// Delete removes the endpoint e, locked by tx, with its delivery log.
func Delete(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, e Endpoint, by audit.Actor) error {
	q := dbgen.New(tx)
	if err := q.DeleteWebhookEndpoint(ctx, dbgen.DeleteWebhookEndpointParams{ID: e.ID, TenantID: tenantID}); err != nil {
		return fmt.Errorf("webhooks: delete: %w", err)
	}
	n, err := q.DeleteEndpointDeliveries(ctx, dbgen.DeleteEndpointDeliveriesParams{EndpointID: e.ID, TenantID: tenantID})
	if err != nil {
		return fmt.Errorf("webhooks: delete deliveries: %w", err)
	}
	details := settingsDetails(e)
	details["deliveries"] = n
	return record(ctx, tx, tenantID, "webhook.deleted", e.ID, details, by)
}

// settingsDetails names the URL's host only: its path or query may hold a
// token, and the audit log is never changed.
func settingsDetails(e Endpoint) map[string]any {
	host := ""
	if u, err := url.Parse(e.URL); err == nil {
		host = u.Host
	}
	return map[string]any{"host": host, "event_types": e.EventTypes, "enabled": e.Enabled}
}

func record(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, action string, endpointID uuid.UUID, details map[string]any, by audit.Actor) error {
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &tenantID, Action: action, TargetType: "webhook", TargetID: &endpointID, Result: audit.Success, Details: details,
	}); err != nil {
		return fmt.Errorf("webhooks: %w", err)
	}
	return nil
}

// Status is where a delivery stands.
type Status string

// The statuses.
const (
	Pending   Status = "pending"
	Delivered Status = "delivered"
	Failed    Status = "failed"
)

// Delivery is one event on its way to one endpoint.
type Delivery struct {
	ID, EndpointID, EventID uuid.UUID
	EventType               string
	Status                  Status
	Attempts                int
	NextAttemptAt           *time.Time // while pending
	LastStatusCode          *int
	LastError               string
}

func delivery(r dbgen.WebhookDelivery, eventType string) Delivery {
	d := Delivery{ID: r.ID, EndpointID: r.EndpointID, EventID: r.EventID, EventType: eventType, Status: Status(r.Status),
		Attempts: int(r.Attempt), LastError: r.LastError.String}
	if r.NextAttemptAt.Valid {
		d.NextAttemptAt = &r.NextAttemptAt.Time
	}
	if r.LastStatusCode.Valid {
		code := int(r.LastStatusCode.Int32)
		d.LastStatusCode = &code
	}
	return d
}

// ListDeliveries lists an endpoint's deliveries, newest first: those before
// an ID (uuid.Nil: from the newest), with one status or (empty) any.
func ListDeliveries(ctx context.Context, tx pgx.Tx, tenantID, endpointID, before uuid.UUID, status Status, limit int32) ([]Delivery, error) {
	rows, err := dbgen.New(tx).ListWebhookDeliveries(ctx, dbgen.ListWebhookDeliveriesParams{
		EndpointID: endpointID, TenantID: tenantID, PageSize: limit,
		Before: uuid.NullUUID{UUID: before, Valid: before != uuid.Nil}, Status: pgtype.Text{String: string(status), Valid: status != ""},
	})
	if err != nil {
		return nil, fmt.Errorf("webhooks: list deliveries: %w", err)
	}
	out := make([]Delivery, len(rows))
	for i, r := range rows {
		out[i] = delivery(r.WebhookDelivery, r.EventType)
	}
	return out, nil
}

func getDelivery(ctx context.Context, q *dbgen.Queries, tenantID, id uuid.UUID) (Delivery, error) {
	r, err := q.GetWebhookDelivery(ctx, dbgen.GetWebhookDeliveryParams{ID: id, TenantID: tenantID})
	if err != nil {
		return Delivery{}, fmt.Errorf("webhooks: get delivery: %w", err)
	}
	return delivery(r.WebhookDelivery, r.EventType), nil
}

// Test queues a webhook.test event to one endpoint, whatever it subscribes to.
func Test(ctx context.Context, tx pgx.Tx, tenantID, endpointID uuid.UUID, by audit.Actor) (Delivery, error) {
	e, err := Get(ctx, tx, tenantID, endpointID)
	if err != nil {
		return Delivery{}, err
	}
	if !e.Enabled {
		return Delivery{}, ErrDisabled
	}
	event, err := events.Publish(ctx, tx, events.Event{TenantID: &tenantID, Type: EventTest, Payload: map[string]any{"webhook_id": endpointID}})
	if err != nil {
		return Delivery{}, fmt.Errorf("webhooks: %w", err)
	}
	q := dbgen.New(tx)
	id := uuid.Must(uuid.NewV7())
	if err := q.InsertWebhookDelivery(ctx, dbgen.InsertWebhookDeliveryParams{ID: id, EndpointID: endpointID, TenantID: tenantID, EventID: event}); err != nil {
		return Delivery{}, fmt.Errorf("webhooks: queue test: %w", err)
	}
	if err := record(ctx, tx, tenantID, "webhook.tested", endpointID, map[string]any{"delivery_id": id.String()}, by); err != nil {
		return Delivery{}, err
	}
	return getDelivery(ctx, q, tenantID, id)
}

// Replay queues a delivery that ended, well or not, once more: the same
// event with the same ID, and a new day of retries.
func Replay(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, by audit.Actor) (Delivery, error) {
	q := dbgen.New(tx)
	d, err := q.LockWebhookDelivery(ctx, dbgen.LockWebhookDeliveryParams{ID: id, TenantID: tenantID})
	if errors.Is(err, pgx.ErrNoRows) {
		return Delivery{}, ErrNotFound
	}
	if err != nil {
		return Delivery{}, fmt.Errorf("webhooks: lock delivery: %w", err)
	}
	e, err := Get(ctx, tx, tenantID, d.EndpointID)
	switch {
	case err != nil:
		return Delivery{}, err
	case !e.Enabled:
		return Delivery{}, ErrDisabled
	case Status(d.Status) == Pending:
		return Delivery{}, ErrPending
	}
	if err := q.RequeueWebhookDelivery(ctx, dbgen.RequeueWebhookDeliveryParams{ID: id, TenantID: tenantID}); err != nil {
		return Delivery{}, fmt.Errorf("webhooks: queue again: %w", err)
	}
	if err := record(ctx, tx, tenantID, "webhook.replayed", d.EndpointID, map[string]any{"delivery_id": id.String()}, by); err != nil {
		return Delivery{}, err
	}
	return getDelivery(ctx, q, tenantID, id)
}
