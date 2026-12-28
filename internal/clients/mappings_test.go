package clients

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func attributeMapping(claim, key string) ClaimMapping {
	return ClaimMapping{Claim: claim, Source: SourceAttribute, SourceKey: key, RequiredScope: "tenant:attributes", InAccessToken: true}
}

func TestClaimMappingValidation(t *testing.T) {
	for _, name := range []string{
		"iss", "sub", "aud", "exp", "iat", "nbf", "jti", "tenant_id", "acr", "amr", "sid", "scope", "client_id", // docs/05 §2.3
		"tenant", "auth_time", "nonce", "at_hash", "Tenant_ID", "SUB",
	} {
		if err := attributeMapping(name, "region").validate(); !errors.Is(err, ErrReservedClaim) {
			t.Errorf("claim %s: err = %v, want ErrReservedClaim", name, err)
		}
	}
	static := func(v string) ClaimMapping {
		return ClaimMapping{Claim: "plan", Source: SourceStatic, StaticValue: json.RawMessage(v), RequiredScope: "openid"}
	}
	for name, m := range map[string]ClaimMapping{
		"no claim name":           attributeMapping("", "region"),
		"space in the name":       attributeMapping("my region", "region"),
		"no scope":                {Claim: "region", Source: SourceAttribute, SourceKey: "region"},
		"no source":               {Claim: "region", RequiredScope: "openid"},
		"bad attribute key":       attributeMapping("region", "Region!"),
		"no attribute key":        attributeMapping("region", ""),
		"key with roles":          {Claim: "groups", Source: SourceRoles, SourceKey: "x", RequiredScope: "roles"},
		"unknown profile field":   {Claim: "pw", Source: SourceProfile, SourceKey: "password", RequiredScope: "profile"},
		"phone behind openid":     {Claim: "mobile", Source: SourceProfile, SourceKey: "phone_number", RequiredScope: "openid"},
		"attribute as email":      attributeMapping("email", "region"),
		"attribute as Email":      attributeMapping("Email", "region"),
		"name as email":           {Claim: "email", Source: SourceProfile, SourceKey: "name", RequiredScope: "profile"},
		"static email_verified":   {Claim: "email_verified", Source: SourceStatic, StaticValue: json.RawMessage(`true`), RequiredScope: "openid"},
		"static permissions":      {Claim: "permissions", Source: SourceStatic, StaticValue: json.RawMessage(`["a:b"]`), RequiredScope: "openid"},
		"permissions as roles":    {Claim: "roles", Source: SourcePermissions, RequiredScope: "roles"},
		"static null":             static(` null `),
		"static not JSON":         static(`{`),
		"static too long":         static(`"` + strings.Repeat("a", maxStaticValue) + `"`),
		"static without a value":  {Claim: "plan", Source: SourceStatic, RequiredScope: "openid"},
		"value on another source": {Claim: "groups", Source: SourceRoles, StaticValue: json.RawMessage(`1`), RequiredScope: "roles"},
		"unknown source":          {Claim: "x", Source: "script", RequiredScope: "openid"},
	} {
		if err := m.validate(); !errors.Is(err, ErrInvalidMapping) {
			t.Errorf("%s: err = %v, want ErrInvalidMapping", name, err)
		}
	}
	for _, m := range []ClaimMapping{
		attributeMapping("https://acme.example/claims/region", "region"),
		{Claim: "mail", Source: SourceProfile, SourceKey: "email", RequiredScope: "email"},
		{Claim: "email", Source: SourceProfile, SourceKey: "email", RequiredScope: "email"},
		{Claim: "groups", Source: SourceRoles, RequiredScope: "openid"},
		{Claim: "permissions", Source: SourcePermissions, RequiredScope: "roles"},
		static(`{"tier": 2}`), static(`false`),
	} {
		if err := m.validate(); err != nil {
			t.Errorf("%s from %s: %v", m.Claim, m.Source, err)
		}
	}
}

func TestClaimMappingScopesAndOverride(t *testing.T) {
	w := newRolesWorld(t)
	ctx := context.Background()
	set := func(c Client, tenant *uuid.UUID, m ClaimMapping) func(pgx.Tx) error {
		return func(tx pgx.Tx) error { return SetClaimMapping(ctx, tx, c, tenant, m, system) }
	}
	acme, beta := &w.acme.id, &w.beta.id
	everywhere, own := attributeMapping("region", "region"), attributeMapping("region", "province")
	own.InAccessToken, own.InUserinfo = false, true

	w.inPlatform(t, set(w.platform, nil, everywhere))
	w.inTenant(t, w.acme, set(w.platform, acme, own))
	w.inTenant(t, w.acme, set(w.platform, acme, own)) // the same again
	w.inTenant(t, w.acme, set(w.acme.client, acme, everywhere))

	refusedIn := func(name string, tenant uuid.UUID, fn func(pgx.Tx) error) {
		t.Helper()
		var err error
		if tenant == uuid.Nil {
			err = w.d.Pool.InPlatformTx(ctx, fn)
		} else {
			err = w.d.Pool.InTenantTx(ctx, tenant, fn)
		}
		if !errors.Is(err, ErrNotMappingOwner) {
			t.Errorf("%s: err = %v, want ErrNotMappingOwner", name, err)
		}
	}
	refusedIn("a Tenant maps for every Tenant", *acme, set(w.platform, nil, own))
	refusedIn("a Tenant maps in another", *acme, set(w.platform, beta, own))
	refusedIn("a Tenant maps another's Client", *acme, set(w.beta.client, acme, own))
	refusedIn("a Tenant Client for every Tenant", uuid.Nil, set(w.acme.client, nil, own))
	refusedIn("a Tenant removes the platform's", *acme, func(tx pgx.Tx) error {
		return RemoveClaimMapping(ctx, tx, w.platform, nil, "region", system)
	})

	effective := func(name string, r rolesTenant, c Client, want ...ClaimMapping) {
		t.Helper()
		read := func(tx pgx.Tx) error {
			got, err := EffectiveClaimMappings(ctx, tx, c.ID, r.id)
			if len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
				t.Errorf("%s: %+v, want %+v", name, got, want)
			}
			return err
		}
		w.inTenant(t, r, read)
		if err := w.d.Pool.InAccountTx(ctx, read); err != nil {
			t.Fatal(err)
		}
	}
	effective("Acme's own mapping", w.acme, w.platform, own)
	effective("Beta gets the platform's", w.beta, w.platform, everywhere)
	effective("Acme's Client", w.acme, w.acme.client, everywhere)

	remove := func(tx pgx.Tx) error { return RemoveClaimMapping(ctx, tx, w.platform, acme, "region", system) }
	w.inTenant(t, w.acme, remove)
	effective("after the removal", w.acme, w.platform, everywhere)
	if err := w.d.Pool.InTenantTx(ctx, *acme, remove); !errors.Is(err, ErrMappingNotFound) {
		t.Errorf("removed twice: err = %v", err)
	}
	w.inPlatform(t, func(tx pgx.Tx) error {
		var set, removed int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action = 'claim_mapping.set'), count(*) FILTER (WHERE action = 'claim_mapping.removed')
			FROM audit_events`).Scan(&set, &removed); err != nil {
			return err
		}
		if set != 3 || removed != 1 {
			t.Errorf("audited %d set, %d removed; want 3, 1", set, removed)
		}
		return nil
	})
}
