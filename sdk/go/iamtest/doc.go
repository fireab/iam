// Package iamtest lets a service test its authorization logic without a
// running IAM. It is the test companion of [iammw]: a stand-in issuer that
// serves discovery and keys on localhost, a factory for good access tokens,
// and a factory for every kind of bad one.
//
//	iss := iamtest.NewIssuer(t)                                  // a localhost "IAM", stopped with the test
//	v := iss.Verifier(t, iammw.Config{TenantOf: tenantFromPath}) // the middleware, pointed at it
//	h := v.Authenticate(v.RequirePermission("inventory:write")(handler))
//
//	token := iss.Token(iamtest.WithPermissions("inventory:write")) // a good token, any claims you like
//	req.Header.Set("Authorization", "Bearer "+token)               // ... call h
//
// # Good tokens
//
// [Minter.Token] makes an access token the IAM would sign: ES256, typ
// at+jwt, the issuer's URL, the Minter's audience, a Tenant, a Session,
// roles and permissions. Options change any claim: [WithTenant],
// [WithPermissions], [WithRoles], [WithACR], [WithExpiresIn], [WithClaim]
// and more.
//
// # Bad tokens
//
// [Minter.Bad] makes a token with exactly one [Defect], and nothing else
// wrong with it, so a service that accepts it lacks one specific check:
// expired, wrong issuer or audience, alg none, HS256 signed with the public
// key, an unknown kid, a missing or foreign tenant_id, and more ([All] lists
// 45). The names are the negative cases of the shared test vectors
// (sdk/testvectors/v1), and a test keeps them in step. [Defect.Expect]
// says the answer the contract requires.
//
//	for _, d := range iamtest.All() {
//	    // every one of them must be refused
//	}
//
// # Keys, outages, revocation
//
// [Issuer.Rotate] publishes a new key and signs with it, [Issuer.SetDown]
// makes the "IAM" fail, and [Issuer.Revoke] with a verifier in introspection
// mode shows a revoked token being refused.
//
// # Webhooks and logout
//
// [SignedWebhook] and [BadWebhook] make deliveries for a receiver;
// [Minter.LogoutToken] and [Minter.BadLogoutToken] make back-channel logout
// tokens.
//
// Everything runs on localhost. Nothing leaves the machine, and the package
// works with go test -race.
//
// # Test code only
//
// This package makes tokens that are deliberately wrong, signs with
// throwaway keys, and serves an issuer that accepts any client credentials.
// Import it from tests and test tools, never from a service's production
// code, and never point a production verifier at an [Issuer].
package iamtest
