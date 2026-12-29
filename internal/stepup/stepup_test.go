package stepup_test

import (
	"testing"
	"time"

	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/stepup"
	"github.com/fireab/iam/internal/token"
)

var now = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

// base is a password session that satisfies the defaults.
func base() stepup.Input {
	return stepup.Input{
		Now: now, Policy: policy.Defaults(), AuthTime: now.Add(-time.Minute), LastSeen: now.Add(-time.Minute), AMR: []string{token.AMRPassword},
		LoginKinds: []string{"email"}, SendsEmail: true, SendsSMS: true, VerifiedKinds: []string{"email"}, PasswordLength: 19,
		RequestStart: now.Add(-10 * time.Second), // the session is older: reused
	}
}

func ptr[T any](v T) *T { return &v }

func with(mut func(*stepup.Input)) stepup.Input {
	in := base()
	mut(&in)
	return in
}

func mfa(level policy.MFALevel, factors ...string) func(*stepup.Input) {
	return func(in *stepup.Input) {
		in.Policy.MFA.Required = &level
		if factors != nil {
			in.Policy.MFA.AllowedFactors = factors
		}
	}
}

func TestEvaluate(t *testing.T) {
	d := func(v time.Duration) *policy.Duration { x := policy.Duration(v); return &x }
	for _, tc := range []struct {
		name string
		in   stepup.Input
		want *stepup.Step // nil: may enter
	}{
		{"defaults ask nothing", base(), nil},

		{"after a reset: an enrolled factor, though MFA is not required", with(func(in *stepup.Input) {
			in.MFAPending, in.HasTOTP = true, true
		}), &stepup.Step{Kind: stepup.MFAPrompt, Supported: true, TOTP: true}},
		{"after a reset: factor passed", with(func(in *stepup.Input) {
			in.MFAPending, in.HasTOTP, in.AMR = true, true, []string{"pwd", "rc"}
		}), nil},
		{"after a reset: no factor to pass", with(func(in *stepup.Input) { in.MFAPending = true }), nil},
		{"after a reset: SMS factor that cannot be sent is refused", with(func(in *stepup.Input) {
			in.MFAPending, in.HasSMS, in.SendsSMS = true, true, false
		}), &stepup.Step{Kind: stepup.MFAPrompt}},

		// Rule 1.
		{"1: auth older than reauth.max_age", with(func(in *stepup.Input) {
			in.Policy.Reauth.MaxAge = d(15 * time.Minute)
			in.AuthTime = now.Add(-16 * time.Minute)
		}), &stepup.Step{Kind: stepup.Reauthenticate, Supported: true}},
		{"1: auth within reauth.max_age", with(func(in *stepup.Input) {
			in.Policy.Reauth.MaxAge = d(15 * time.Minute)
			in.AuthTime = now.Add(-14 * time.Minute)
		}), nil},
		{"1: request max_age shorter than the policy's", with(func(in *stepup.Input) {
			in.Policy.Reauth.MaxAge = d(time.Hour)
			in.MaxAge = ptr(5 * time.Minute)
			in.AuthTime = now.Add(-10 * time.Minute)
		}), &stepup.Step{Kind: stepup.Reauthenticate, Supported: true}},

		{"1: max_age=0 (prompt=login) met by a login in this request", with(func(in *stepup.Input) {
			in.MaxAge = ptr(time.Duration(0))
			in.AuthTime = now.Add(-5 * time.Second)
		}), nil},
		{"1: max_age=0 asks a reused session again", with(func(in *stepup.Input) {
			in.MaxAge = ptr(time.Duration(0))
		}), &stepup.Step{Kind: stepup.Reauthenticate, Supported: true}},

		{"1: older than this Tenant's session.absolute_lifetime", with(func(in *stepup.Input) {
			in.Policy.Session.AbsoluteLifetime = dur(time.Hour)
			in.AuthTime = now.Add(-2 * time.Hour)
			in.LastSeen = now.Add(-time.Minute)
		}), &stepup.Step{Kind: stepup.Reauthenticate, Supported: true}},
		{"1: idle longer than this Tenant's session.idle_timeout", with(func(in *stepup.Input) {
			in.Policy.Session.IdleTimeout = dur(10 * time.Minute)
			in.LastSeen = now.Add(-11 * time.Minute)
		}), &stepup.Step{Kind: stepup.Reauthenticate, Supported: true}},
		{"1: within this Tenant's session lifetimes", with(func(in *stepup.Input) {
			in.Policy.Session.IdleTimeout = dur(10 * time.Minute)
			in.LastSeen = now.Add(-9 * time.Minute)
		}), nil},
		{"1: a sign-in in this request meets the session lifetimes", with(func(in *stepup.Input) {
			in.Policy.Session.AbsoluteLifetime = dur(5 * time.Minute)
			in.Policy.Session.IdleTimeout = dur(time.Minute)
			in.AuthTime = now.Add(-5 * time.Second)
			in.LastSeen = now.Add(-5 * time.Second)
		}), nil},

		// Rule 2.
		{"2: mfa any, TOTP enrolled: prompt", with(func(in *stepup.Input) {
			mfa(policy.MFAAny)(in)
			in.HasTOTP = true
		}), &stepup.Step{Kind: stepup.MFAPrompt, Supported: true, TOTP: true}},
		{"2: mfa any, nothing enrolled: forced enrollment", with(mfa(policy.MFAAny)),
			&stepup.Step{Kind: stepup.MFAEnroll, Supported: true, TOTP: true, Passkey: true}},
		{"2: otp in the session satisfies it", with(func(in *stepup.Input) {
			mfa(policy.MFAAny)(in)
			in.AMR = []string{token.AMRPassword, token.AMRTOTP}
		}), nil},
		{"2: a recovery code satisfies it", with(func(in *stepup.Input) {
			mfa(policy.MFAAny)(in)
			in.AMR = []string{token.AMRPassword, token.AMRRecoveryCode}
		}), nil},
		{"2: a recovery code does not count when TOTP is not allowed", with(func(in *stepup.Input) {
			mfa(policy.MFAAny, "passkey")(in)
			in.AMR = []string{token.AMRPassword, token.AMRRecoveryCode}
		}), &stepup.Step{Kind: stepup.MFAEnroll, Supported: true, Passkey: true}},
		{"2: acr_values are alternatives: the weakest listed is the minimum", with(func(in *stepup.Input) {
			in.ACRValues = []string{token.ACRPhishingResistant, token.ACRPassword}
		}), nil},
		{"2: unknown acr_values are ignored", with(func(in *stepup.Input) {
			in.ACRValues = []string{"urn:example:gold"}
		}), nil},
		{"2: otp does not count when TOTP is not allowed", with(func(in *stepup.Input) {
			mfa(policy.MFAAny, "passkey")(in)
			in.AMR, in.HasTOTP = []string{token.AMRPassword, token.AMRTOTP}, true
		}), &stepup.Step{Kind: stepup.MFAEnroll, Supported: true, Passkey: true}},
		{"2: acr_values mfa raises a no-MFA policy", with(func(in *stepup.Input) {
			in.ACRValues = []string{token.ACRMFA}
		}), &stepup.Step{Kind: stepup.MFAEnroll, Supported: true, TOTP: true, Passkey: true}},

		// Rule 2 with SMS: only where the Tenant allows it.
		{"2: sms does not count by default", with(func(in *stepup.Input) {
			mfa(policy.MFAAny)(in)
			in.AMR, in.HasSMS = []string{token.AMRPassword, token.AMRSMS}, true
		}), &stepup.Step{Kind: stepup.MFAEnroll, Supported: true, TOTP: true, Passkey: true}},
		{"2: sms satisfies it where allowed", with(func(in *stepup.Input) {
			mfa(policy.MFAAny, "totp", "sms")(in)
			in.AMR = []string{token.AMRPassword, token.AMRSMS}
		}), nil},
		{"2: both factors enrolled: either", with(func(in *stepup.Input) {
			mfa(policy.MFAAny, "totp", "sms")(in)
			in.HasTOTP, in.HasSMS = true, true
		}), &stepup.Step{Kind: stepup.MFAPrompt, Supported: true, TOTP: true, SMS: true}},
		{"2: only sms allowed: enroll it", with(mfa(policy.MFAAny, "sms")),
			&stepup.Step{Kind: stepup.MFAEnroll, Supported: true, SMS: true}},
		{"2: only sms allowed, no provider: refused", with(func(in *stepup.Input) {
			mfa(policy.MFAAny, "sms")(in)
			in.SendsSMS = false
		}), &stepup.Step{Kind: stepup.MFAEnroll}},
		{"2: a TOTP this Tenant does not allow is proved before sms is added", with(func(in *stepup.Input) {
			mfa(policy.MFAAny, "sms")(in)
			in.HasTOTP = true
		}), &stepup.Step{Kind: stepup.MFAPrompt, Supported: true, TOTP: true}},
		{"2: then sms is enrolled", with(func(in *stepup.Input) {
			mfa(policy.MFAAny, "sms")(in)
			in.HasTOTP, in.AMR = true, []string{token.AMRPassword, token.AMRTOTP}
		}), &stepup.Step{Kind: stepup.MFAEnroll, Supported: true, SMS: true}},

		// Rule 3.
		{"3: phishing_resistant never accepts sms", with(func(in *stepup.Input) {
			mfa(policy.MFAPhishingResistant, "totp", "passkey", "sms")(in)
			in.AMR = []string{token.AMRPassword, token.AMRSMS}
		}), &stepup.Step{Kind: stepup.MFAEnroll, Supported: true, Passkey: true}},
		{"3: phishing_resistant refuses otp", with(func(in *stepup.Input) {
			mfa(policy.MFAPhishingResistant)(in)
			in.AMR = []string{token.AMRPassword, token.AMRTOTP, token.AMRRecoveryCode}
		}), &stepup.Step{Kind: stepup.MFAEnroll, Supported: true, Passkey: true}},
		{"3: phishing_resistant accepts a passkey", with(func(in *stepup.Input) {
			mfa(policy.MFAPhishingResistant)(in)
			in.AMR = []string{token.AMRHardwareKey}
		}), nil},
		{"3: acr_values phr", with(func(in *stepup.Input) {
			in.ACRValues = []string{token.ACRPhishingResistant}
			in.AMR = []string{token.AMRPassword, token.AMRTOTP}
		}), &stepup.Step{Kind: stepup.MFAEnroll, Supported: true, Passkey: true}},

		{"3: a passkey the Account has is asked for", with(func(in *stepup.Input) {
			mfa(policy.MFAPhishingResistant)(in)
			in.AMR, in.HasTOTP, in.HasPasskey = []string{token.AMRPassword, token.AMRTOTP}, true, true
		}), &stepup.Step{Kind: stepup.MFAPrompt, Supported: true, Passkey: true}},
		{"3: a TOTP is proved before a passkey is added", with(func(in *stepup.Input) {
			mfa(policy.MFAPhishingResistant)(in)
			in.HasTOTP = true
		}), &stepup.Step{Kind: stepup.MFAPrompt, Supported: true, TOTP: true}},
		{"3: phr where the Policy allows no passkey: refused", with(func(in *stepup.Input) {
			in.Policy.MFA.AllowedFactors = []string{"totp"}
			in.ACRValues = []string{token.ACRPhishingResistant}
		}), &stepup.Step{Kind: stepup.MFAEnroll}},

		// Passkeys elsewhere.
		{"2: a passkey login satisfies it", with(func(in *stepup.Input) {
			mfa(policy.MFAAny)(in)
			in.AMR, in.HasPasskey = []string{token.AMRSoftwareKey}, true
		}), nil},
		{"2: TOTP or passkey: either", with(func(in *stepup.Input) {
			mfa(policy.MFAAny)(in)
			in.HasTOTP, in.HasPasskey = true, true
		}), &stepup.Step{Kind: stepup.MFAPrompt, Supported: true, TOTP: true, Passkey: true}},
		{"2: a passkey this Tenant does not allow is proved before TOTP is added", with(func(in *stepup.Input) {
			mfa(policy.MFAAny, "totp")(in)
			in.HasPasskey = true
		}), &stepup.Step{Kind: stepup.MFAPrompt, Supported: true, Passkey: true}},
		{"after a reset: a passkey is a factor to pass", with(func(in *stepup.Input) {
			in.MFAPending, in.HasPasskey = true, true
		}), &stepup.Step{Kind: stepup.MFAPrompt, Supported: true, Passkey: true}},
		{"1: a passkey re-authenticates too", with(func(in *stepup.Input) {
			in.MaxAge, in.HasPasskey = ptr(time.Duration(0)), true
		}), &stepup.Step{Kind: stepup.Reauthenticate, Supported: true, Passkey: true}},
		{"5: a passkey login needs a verified Identifier of an allowed kind", with(func(in *stepup.Input) {
			in.Policy.Identifiers.AllowedForLogin = []string{"phone"}
			in.AMR, in.VerifiedKinds = []string{token.AMRHardwareKey}, []string{"email", "phone"}
		}), nil},
		{"5: the kind recorded for a passkey login does not count", with(func(in *stepup.Input) {
			in.Policy.Identifiers.Required = nil
			in.AMR, in.LoginKinds, in.VerifiedKinds = []string{token.AMRHardwareKey}, []string{"email"}, nil
		}), &stepup.Step{Kind: stepup.LoginIdentifier, IdentifierKind: "email", Supported: true}},
		{"6: a password used after a passkey login matters", with(func(in *stepup.Input) {
			in.Policy.Password.MinLength = ptr(20)
			in.AMR = []string{token.AMRHardwareKey, token.AMRPassword}
		}), &stepup.Step{Kind: stepup.ChangePassword, MinLength: 20, Supported: true}},
		{"5: a passkey login without one", with(func(in *stepup.Input) {
			in.Policy.Identifiers.AllowedForLogin = []string{"phone"}
			in.AMR = []string{token.AMRHardwareKey}
		}), &stepup.Step{Kind: stepup.LoginIdentifier, IdentifierKind: "phone", Supported: true}},
		{"6: a short password does not matter to a passkey login", with(func(in *stepup.Input) {
			in.Policy.Password.MinLength = ptr(20)
			in.AMR = []string{token.AMRHardwareKey}
		}), nil},

		// Rule 4.
		{"4: required phone not verified", with(func(in *stepup.Input) {
			in.Policy.Identifiers.Required = []string{"email", "phone"}
		}), &stepup.Step{Kind: stepup.VerifyIdentifier, IdentifierKind: "phone", Supported: true}},
		{"4: required email not verified", with(func(in *stepup.Input) {
			in.VerifiedKinds = nil
		}), &stepup.Step{Kind: stepup.VerifyIdentifier, IdentifierKind: "email", Supported: true}},

		// Rule 5.
		{"5: email not allowed for login", with(func(in *stepup.Input) {
			in.Policy.Identifiers.AllowedForLogin = []string{"phone"}
		}), &stepup.Step{Kind: stepup.LoginIdentifier, IdentifierKind: "phone", Supported: true}},

		{"5: a phone proved in the session meets it", with(func(in *stepup.Input) {
			in.Policy.Identifiers.AllowedForLogin = []string{"phone"}
			in.LoginKinds = []string{"email", "phone"}
		}), nil},
		{"5: the kind the Account has is asked for", with(func(in *stepup.Input) {
			in.Policy.Identifiers.AllowedForLogin = []string{"phone", "email"}
			in.LoginKinds = []string{"username"}
		}), &stepup.Step{Kind: stepup.LoginIdentifier, IdentifierKind: "email", Supported: true}},
		{"4: no provider for the code: refused", with(func(in *stepup.Input) {
			in.Policy.Identifiers.Required, in.SendsSMS = []string{"phone"}, false
		}), &stepup.Step{Kind: stepup.VerifyIdentifier, IdentifierKind: "phone"}},

		// Rule 6.
		{"6: password shorter than the minimum", with(func(in *stepup.Input) {
			in.Policy.Password.MinLength = ptr(20)
		}), &stepup.Step{Kind: stepup.ChangePassword, MinLength: 20, Supported: true}},
		{"6: a temporary password", with(func(in *stepup.Input) { in.MustChangePassword = true }),
			&stepup.Step{Kind: stepup.ChangePassword, MinLength: 10, Supported: true}},
		{"6: no password, nothing to change", with(func(in *stepup.Input) {
			in.Policy.Password.MinLength, in.PasswordLength = ptr(20), 0
		}), nil},

		// Rule 1: revoked in the Tenant (F10).
		{"1: revoked in the Tenant since the authentication", with(func(in *stepup.Input) {
			in.RevokedInTenant = in.AuthTime.Add(time.Minute)
		}), &stepup.Step{Kind: stepup.Reauthenticate, Supported: true}},
		{"1: authenticated again since the revocation", with(func(in *stepup.Input) {
			in.RevokedInTenant = in.AuthTime.Add(-time.Minute)
		}), nil},

		// Rule 7.
		{"7: over the limit with deny_new", with(func(in *stepup.Input) {
			in.Policy.Session.MaxActive, in.Policy.Session.OnLimit = ptr(2), ptr(policy.OnLimitDenyNew)
			in.OverSessionLimit = true
		}), &stepup.Step{Kind: stepup.SessionLimit, OnLimit: policy.OnLimitDenyNew, Supported: true}},
		{"7: over the limit with evict_oldest needs no step", with(func(in *stepup.Input) {
			in.Policy.Session.MaxActive, in.Policy.Session.OnLimit = ptr(1), ptr(policy.OnLimitEvictOldest)
			in.OverSessionLimit = true
		}), nil},
		{"7: within the limit", with(func(in *stepup.Input) {
			in.Policy.Session.MaxActive, in.Policy.Session.OnLimit = ptr(1), ptr(policy.OnLimitDenyNew)
		}), nil},

		// Order: the earliest unmet rule wins.
		{"order: reauth before mfa", with(func(in *stepup.Input) {
			mfa(policy.MFAAny)(in)
			in.Policy.Reauth.MaxAge = d(time.Minute)
			in.AuthTime = now.Add(-time.Hour)
		}), &stepup.Step{Kind: stepup.Reauthenticate, Supported: true}},
		{"order: mfa before password", with(func(in *stepup.Input) {
			mfa(policy.MFAAny)(in)
			in.Policy.Password.MinLength = ptr(20)
		}), &stepup.Step{Kind: stepup.MFAEnroll, Supported: true, TOTP: true, Passkey: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, need := stepup.Evaluate(tc.in)
			switch {
			case tc.want == nil && need:
				t.Errorf("asked for %+v, want nothing", got)
			case tc.want != nil && !need:
				t.Errorf("asked nothing, want %+v", *tc.want)
			case tc.want != nil && got != *tc.want:
				t.Errorf("step %+v, want %+v", got, *tc.want)
			}
		})
	}
}

func dur(d time.Duration) *policy.Duration { v := policy.Duration(d); return &v }
