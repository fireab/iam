package oidcprovider

import (
	"context"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/identity"
)

// GetRefreshTokenInfo tells the revocation endpoint whether a token is one
// of the authenticated Client's refresh tokens. Another Client's token is
// reported as unknown, so it is never revoked (RFC 7009 §2.1); the
// endpoint still answers 200 (§2.2). The token itself is the ID handed back
// to RevokeToken.
func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID, rt string) (string, string, error) {
	owner, accountID, ok, err := s.sessions.RefreshOwner(ctx, rt)
	if err != nil {
		return "", "", serverError(ctx, "refresh owner", err)
	}
	if !ok || owner != clientID {
		return "", "", op.ErrInvalidRefreshToken
	}
	return identity.Subject(accountID), rt, nil
}

// RevokeToken revokes a refresh token's whole Grant (its family). Access
// tokens are self-contained JWTs valid for at most 15 minutes (the
// tokens.access_token_ttl hard limit, docs/06 §3); revoking
// one is accepted and changes nothing (RFC 7009 §2.2 allows this), and
// revoking its refresh token or ending the session stops renewal.
func (s *Storage) RevokeToken(ctx context.Context, tokenOrID, _, clientID string) *oidc.Error {
	if err := s.sessions.RevokeRefresh(ctx, tokenOrID, clientID, requestActor(ctx)); err != nil {
		return serverError(ctx, "revoke", err)
	}
	return nil
}
