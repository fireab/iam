package httpapi

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/policy"
)

// inTenant runs fn in the caller's Tenant with the caller.
func (s *Server) inTenant(ctx context.Context, fn func(pgx.Tx, oidcprovider.ServiceCaller) error) error {
	c, err := caller(ctx)
	if err != nil {
		return err
	}
	return InTenant(ctx, s.Pool, func(tx pgx.Tx) error { return fn(tx, c) })
}

// inUsable is inTenant with a Client the Tenant uses: its own, or a
// Platform Client it has enabled.
func (s *Server) inUsable(ctx context.Context, cli string, fn func(pgx.Tx, oidcprovider.ServiceCaller, clients.Client) error) error {
	id, err := pathID("cli_", cli)
	if err != nil {
		return err
	}
	return s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		c, err := clients.GetUsable(ctx, tx, by.TenantID, id)
		if errors.Is(err, clients.ErrNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return fn(tx, by, c)
	})
}

// GetTenantPolicy returns the Tenant Policy as saved.
func (s *Server) GetTenantPolicy(ctx context.Context, _ apigen.GetTenantPolicyRequestObject) (apigen.GetTenantPolicyResponseObject, error) {
	var out apigen.TenantPolicy
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		st, err := policy.GetTenant(ctx, tx, by.TenantID)
		if err != nil {
			return err
		}
		out.Policy, out.UpdatedAt, out.Etag, err = policyParts(st)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.GetTenantPolicy200JSONResponse{Body: out, Headers: apigen.GetTenantPolicy200ResponseHeaders{ETag: &out.Etag}}, nil
}

// ReplaceTenantPolicy replaces the Tenant Policy and answers with the
// difference.
func (s *Server) ReplaceTenantPolicy(ctx context.Context, r apigen.ReplaceTenantPolicyRequestObject) (apigen.ReplaceTenantPolicyResponseObject, error) {
	p, err := policyBody(ctx)
	if err != nil {
		return nil, err
	}
	var out apigen.TenantPolicySaved
	if err := s.inTenant(ctx, func(tx pgx.Tx, by oidcprovider.ServiceCaller) error {
		before, err := policy.LockTenant(ctx, tx, by.TenantID)
		if err != nil {
			return err
		}
		if err := checkTag(r.Params.IfMatch, etag(int64(before.Version))); err != nil {
			return err
		}
		if _, err := policy.SetTenant(ctx, tx, clientActor(by.ID), by.TenantID, p); err != nil {
			return policyError(err)
		}
		after, err := policy.GetTenant(ctx, tx, by.TenantID)
		if err != nil {
			return err
		}
		out.Diff = policyDiff(before.Policy, after.Policy)
		out.Policy, out.UpdatedAt, out.Etag, err = policyParts(after)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.ReplaceTenantPolicy200JSONResponse{Body: out, Headers: apigen.ReplaceTenantPolicy200ResponseHeaders{ETag: &out.Etag}}, nil
}

// GetClientPolicy returns a Client's Policy in the caller's Tenant as saved.
func (s *Server) GetClientPolicy(ctx context.Context, r apigen.GetClientPolicyRequestObject) (apigen.GetClientPolicyResponseObject, error) {
	var out apigen.ClientPolicy
	if err := s.inUsable(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		st, err := policy.GetClient(ctx, tx, by.TenantID, c.ID)
		if err != nil {
			return err
		}
		out.Policy, out.UpdatedAt, out.Etag, err = policyParts(st)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.GetClientPolicy200JSONResponse{Body: out, Headers: apigen.GetClientPolicy200ResponseHeaders{ETag: &out.Etag}}, nil
}

// ReplaceClientPolicy replaces a Client's Policy in the caller's Tenant. It
// can only be stricter than the Tenant Policy.
func (s *Server) ReplaceClientPolicy(ctx context.Context, r apigen.ReplaceClientPolicyRequestObject) (apigen.ReplaceClientPolicyResponseObject, error) {
	p, err := policyBody(ctx)
	if err != nil {
		return nil, err
	}
	var out apigen.ClientPolicySaved
	if err := s.inUsable(ctx, r.Cli, func(tx pgx.Tx, by oidcprovider.ServiceCaller, c clients.Client) error {
		if !c.IsPlatform() { // so that it is not deleted meanwhile
			if _, err := clients.LockOwn(ctx, tx, by.TenantID, c.ID); err != nil {
				return clientError(err)
			}
		}
		before, err := policy.LockClient(ctx, tx, by.TenantID, c.ID)
		if err != nil {
			return err
		}
		if err := checkTag(r.Params.IfMatch, etag(int64(before.Version))); err != nil {
			return err
		}
		if _, err := policy.SetClient(ctx, tx, clientActor(by.ID), c.ClientID, &by.TenantID, p); err != nil {
			return policyError(err)
		}
		after, err := policy.GetClient(ctx, tx, by.TenantID, c.ID)
		if err != nil {
			return err
		}
		out.Diff = policyDiff(before.Policy, after.Policy)
		out.Policy, out.UpdatedAt, out.Etag, err = policyParts(after)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.ReplaceClientPolicy200JSONResponse{Body: out, Headers: apigen.ReplaceClientPolicy200ResponseHeaders{ETag: &out.Etag}}, nil
}

// policyBody reads a policy document strictly, from the bytes as sent.
func policyBody(ctx context.Context) (policy.Policy, error) {
	raw, _ := ctx.Value(bodyKey{}).([]byte)
	if len(bytes.TrimSpace(raw)) == 0 { // Decode reads it as no settings
		return policy.Policy{}, badRequest("The body is empty")
	}
	p, err := policy.Decode(raw)
	if err != nil {
		return p, policyError(err)
	}
	return p, nil
}

func policyParts(st policy.Stored) (doc []byte, at *time.Time, tag string, err error) {
	if doc, err = policy.Encode(st.Policy); err != nil {
		return nil, nil, "", err
	}
	if !st.UpdatedAt.IsZero() {
		t := st.UpdatedAt.UTC()
		at = &t
	}
	return doc, at, etag(int64(st.Version)), nil
}

func policyDiff(before, after policy.Policy) []apigen.PolicyChange {
	out := []apigen.PolicyChange{}
	for path, ch := range policy.Diff(before, after) {
		out = append(out, apigen.PolicyChange{Path: path, Before: ch.Before, After: ch.After})
	}
	slices.SortFunc(out, func(a, b apigen.PolicyChange) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// policyPointer turns a setting's path (tokens.access_token_ttl,
// identifiers.required[0]) into a JSON Pointer.
var policyPointer = strings.NewReplacer("~", "~0", "/", "~1", ".", "/", "[", "/", "]", "")

func policyError(err error) error {
	var bad *policy.ValidationError
	switch {
	case !errors.As(err, &bad):
		return err
	}
	e := &Error{Status: http.StatusUnprocessableEntity, Code: "policy_invalid", Title: "The Policy is not valid"}
	code := "invalid_value"
	switch {
	case errors.Is(err, policy.ErrLooser):
		e.Code, e.Title, code = "policy_looser", "The Client Policy is looser than the policy above it", "looser"
	case errors.Is(err, policy.ErrConflict):
		e.Code, e.Title, code = "policy_conflict", "The Tenant Policy conflicts with a Client Policy", "conflict"
	}
	for _, f := range bad.Fields {
		pointer := ""
		if f.Field != "" {
			pointer = "/" + policyPointer.Replace(f.Field)
		}
		e.Errors = append(e.Errors, fieldError(pointer, code, sentence(f.Message)))
	}
	return e
}

// sentence starts a message with a capital letter.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
