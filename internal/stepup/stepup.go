// Package stepup decides what extra authentication or enrollment an IAM
// Session needs before it may enter a Tenant with a Client (docs/06 §4,
// docs/04 F2, ADR 0002): a Tenant's Policy is enforced as a Step-up when the
// Account enters, never by changing its Credentials. Evaluate is a pure
// function of the effective Policy, the session and the Account's factors;
// the provider gathers the inputs and the login UI runs the step.
package stepup

import (
	"slices"
	"time"

	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/token"
)

// Kind is the step the session needs next.
type Kind string

// The steps, in evaluation order (docs/06 §4).
const (
	// Reauthenticate: the primary authentication is too old (rule 1).
	Reauthenticate Kind = "reauthenticate"
	// MFAPrompt: enter a second factor the Account has (rules 2 and 3).
	MFAPrompt Kind = "mfa_prompt"
	// MFAEnroll: the Account has no allowed second factor; enroll one (rules 2 and 3).
	MFAEnroll Kind = "mfa_enroll"
	// VerifyIdentifier: a required Identifier kind is not verified (rule 4).
	VerifyIdentifier Kind = "verify_identifier"
	// LoginIdentifier: the session signed in with an Identifier kind the
	// Policy does not allow for login; verify an allowed one (rule 5).
	LoginIdentifier Kind = "login_identifier"
	// ChangePassword: the password is shorter than the minimum (rule 6).
	ChangePassword Kind = "change_password"
	// SessionLimit: too many active sessions (rule 7, F11).
	SessionLimit Kind = "session_limit"
)

// Step is what the session must do next.
type Step struct {
	Kind Kind
	// Supported is false for a step the IAM cannot run (no provider sends
	// the code, or no allowed factor is strong enough): the login is
	// refused instead of prompted.
	Supported bool
	// TOTP, SMS and Passkey are the factors offered (MFAPrompt, MFAEnroll).
	// Passkey is also set for Reauthenticate when the Account has one: it
	// does in place of the password.
	TOTP, SMS, Passkey bool
	// IdentifierKind is the Identifier kind to verify (VerifyIdentifier),
	// or an allowed one (LoginIdentifier).
	IdentifierKind string
	// MinLength is the required password length (ChangePassword).
	MinLength int
	// OnLimit is what happens at the session limit (SessionLimit).
	OnLimit string
}

// Input is everything Evaluate looks at.
type Input struct {
	Now    time.Time
	Policy policy.Policy // effective: every setting filled (policy.Defaults underneath)

	// The IAM Session.
	AuthTime time.Time
	// LastSeen is when the session last entered a Tenant (or changed its
	// factors), before this request: the start of its idle time.
	LastSeen time.Time
	AMR      []string
	// LoginKinds are the Identifier kinds the session signed in with or
	// proved with a code since.
	LoginKinds []string
	// SendsEmail and SendsSMS: the IAM can send codes that way.
	SendsEmail, SendsSMS bool

	// The authorization request.
	MaxAge    *time.Duration // max_age, if sent (0 for prompt=login)
	ACRValues []string       // acr_values, if sent
	// RequestStart is when the authorization request began: an
	// authentication done since then is fresh whatever the max age (else
	// max_age=0 or a short max age could never be met).
	RequestStart time.Time
	// RevokedInTenant is when this session's Grant for the Client in the
	// Tenant was revoked there (an admin, the Membership, the Client
	// disabled: F10); zero if it was not. The session must authenticate
	// again since then to enter.
	RevokedInTenant time.Time

	// The Account.
	HasTOTP        bool
	HasSMS         bool // SMS factor enabled
	HasPasskey     bool
	VerifiedKinds  []string // Identifier kinds with a verified Identifier
	PasswordLength int      // length at set time; 0: no password
	// MFAPending: the password was reset and no second factor was passed
	// since (docs/04 F12).
	MFAPending bool
	// OverSessionLimit: this session entering would put the Account above
	// one of the Policy's session limits (the caller counts each limit in
	// its own scope, F11).
	OverSessionLimit bool
}

// factorOf maps a second-factor amr value to the policy factor it is.
var factorOf = map[string]string{
	token.AMRTOTP: "totp", token.AMRSMS: "sms",
	token.AMRHardwareKey: "passkey", token.AMRSoftwareKey: "passkey",
}

// Evaluate returns the first step the session still needs, in the order of
// docs/06 §4, or false when it may enter. A step the session already did
// (recorded in its amr and auth_time) is not asked again, so one Step-up
// satisfies every Tenant with the same or weaker rules.
func Evaluate(in Input) (Step, bool) {
	p := in.Policy

	// 1. The primary authentication must be recent enough.
	maxAge := in.MaxAge
	if p.Reauth != nil && p.Reauth.MaxAge != nil {
		if d := p.Reauth.MaxAge.D(); maxAge == nil || d < *maxAge {
			maxAge = &d
		}
	}
	if maxAge != nil && in.AuthTime.Before(in.RequestStart) && in.Now.Sub(in.AuthTime) > *maxAge {
		return Step{Kind: Reauthenticate, Supported: true, Passkey: in.HasPasskey}, true
	}
	// A session cut off in this Tenant comes back only by authenticating.
	if !in.RevokedInTenant.IsZero() && !in.AuthTime.After(in.RevokedInTenant) {
		return Step{Kind: Reauthenticate, Supported: true, Passkey: in.HasPasskey}, true
	}
	// The session must also be within this Tenant's own session lifetimes
	// (docs/06 §4 "Session lifetimes"): the IAM Session may be valid for a looser Tenant and
	// still too old or too idle for this one. Signing in again (here,
	// re-entering the password) starts both over.
	if idle, absolute := p.Session.Lifetimes(); in.AuthTime.Before(in.RequestStart) {
		if absolute > 0 && in.Now.Sub(in.AuthTime) > absolute {
			return Step{Kind: Reauthenticate, Supported: true, Passkey: in.HasPasskey}, true
		}
		if idle > 0 && in.LastSeen.Before(in.RequestStart) && in.Now.Sub(in.LastSeen) > idle {
			return Step{Kind: Reauthenticate, Supported: true, Passkey: in.HasPasskey}, true
		}
	}

	// After a password reset an enrolled factor is passed once, whatever
	// the Policy asks: the reset proved one Identifier, not the Account.
	if in.MFAPending {
		if step, need := proveFactor(in); need {
			return step, true
		}
	}

	// 2 and 3. Second factor, as strong as the Policy or the Client's
	// acr_values ask (the stronger of the two).
	level := policy.MFANone
	if p.MFA != nil && p.MFA.Required != nil {
		level = *p.MFA.Required
	}
	if asked := acrLevel(in.ACRValues); mfaRank[asked] > mfaRank[level] {
		level = asked
	}
	var allowed []string
	if p.MFA != nil {
		allowed = p.MFA.AllowedFactors
	}
	if level == policy.MFAPhishingResistant {
		// Rule 3: of the allowed factors only a passkey will do.
		allowed = slices.DeleteFunc(slices.Clone(allowed), func(f string) bool { return f != "passkey" })
	}
	if level != policy.MFANone && !hasSecondFactor(in.AMR, allowed) {
		return mfaStep(in, allowed), true
	}

	// 4. Every required Identifier kind verified on the Account.
	if p.Identifiers != nil {
		for _, kind := range p.Identifiers.Required {
			if !slices.Contains(in.VerifiedKinds, kind) {
				return Step{Kind: VerifyIdentifier, IdentifierKind: kind, Supported: in.sends(kind)}, true
			}
		}
		// 5. Signed in with an Identifier kind allowed for login, or proved
		// one of an allowed kind since. One the Account already has is
		// asked for before a new one.
		allowed := p.Identifiers.AllowedForLogin
		kinds := in.LoginKinds
		if !slices.Contains(in.AMR, token.AMRPassword) {
			// Signed in with a passkey, so with no Identifier at all: having
			// a verified one of an allowed kind is enough.
			kinds = slices.Concat(kinds, in.VerifiedKinds)
		}
		if !slices.ContainsFunc(kinds, func(k string) bool { return slices.Contains(allowed, k) }) {
			kind := ""
			if len(allowed) > 0 {
				kind = allowed[0]
			}
			if i := slices.IndexFunc(allowed, func(k string) bool { return slices.Contains(in.VerifiedKinds, k) }); i >= 0 {
				kind = allowed[i]
			}
			return Step{Kind: LoginIdentifier, IdentifierKind: kind, Supported: in.sends(kind)}, true
		}
	}

	// 6. A password set before the minimum grew, once it is used.
	if slices.Contains(in.AMR, token.AMRPassword) && p.Password != nil && p.Password.MinLength != nil && in.PasswordLength > 0 && in.PasswordLength < *p.Password.MinLength {
		return Step{Kind: ChangePassword, MinLength: *p.Password.MinLength, Supported: true}, true
	}

	// 7. Session limit (F11). Only deny_new stops the login: the user signs
	// a device out on the Step-up page. evict_oldest needs no step: the
	// oldest session's Grants are revoked when the new Grant is created.
	if in.OverSessionLimit && p.Session != nil && p.Session.OnLimit != nil && *p.Session.OnLimit == policy.OnLimitDenyNew {
		return Step{Kind: SessionLimit, OnLimit: policy.OnLimitDenyNew, Supported: true}, true
	}
	return Step{}, false
}

// sends reports whether a code can be sent to an Identifier of this kind.
func (in Input) sends(kind string) bool {
	return (kind == "email" && in.SendsEmail) || (kind == "phone" && in.SendsSMS)
}

// mfaStep is the step of rules 2 and 3: prompt for an allowed factor the
// Account has, else force enrollment of one. An Account whose factors are
// all of a kind this Tenant does not allow proves one of them first: a
// password alone must never add a factor beside an existing one, or it
// could replace it.
func mfaStep(in Input, allowed []string) Step {
	totp, sms := slices.Contains(allowed, "totp"), slices.Contains(allowed, "sms") && in.SendsSMS
	passkey := slices.Contains(allowed, "passkey")
	if (totp && in.HasTOTP) || (sms && in.HasSMS) || (passkey && in.HasPasskey) {
		return Step{Kind: MFAPrompt, Supported: true, TOTP: totp && in.HasTOTP, SMS: sms && in.HasSMS, Passkey: passkey && in.HasPasskey}
	}
	if !totp && !sms && !passkey {
		return Step{Kind: MFAEnroll} // no SMS provider, or acr_values ask for more than the Policy allows
	}
	if step, need := proveFactor(in); need {
		return step
	}
	return Step{Kind: MFAEnroll, Supported: true, TOTP: totp, SMS: sms, Passkey: passkey}
}

// proveFactor prompts for any factor the Account has, allowed by the Policy
// or not, unless the session passed one or there is none.
func proveFactor(in Input) (Step, bool) {
	passed := slices.ContainsFunc([]string{token.AMRTOTP, token.AMRRecoveryCode, token.AMRSMS, token.AMRHardwareKey, token.AMRSoftwareKey},
		func(m string) bool { return slices.Contains(in.AMR, m) })
	if passed || (!in.HasTOTP && !in.HasSMS && !in.HasPasskey) {
		return Step{}, false
	}
	step := Step{Kind: MFAPrompt, TOTP: in.HasTOTP, SMS: in.HasSMS && in.SendsSMS, Passkey: in.HasPasskey}
	step.Supported = step.TOTP || step.SMS || step.Passkey
	return step, true
}

var mfaRank = map[policy.MFALevel]int{policy.MFANone: 0, policy.MFAAny: 1, policy.MFAPhishingResistant: 2}

// acrLevel is the second-factor level acr_values asks for. The values are
// alternatives in order of preference (OIDC Core §3.1.2.1), so any of them
// would do: the weakest one known is the minimum. Unknown values are
// ignored.
func acrLevel(values []string) policy.MFALevel {
	byACR := map[string]policy.MFALevel{
		token.ACRPassword: policy.MFANone, token.ACRMFA: policy.MFAAny, token.ACRPhishingResistant: policy.MFAPhishingResistant,
	}
	level, found := policy.MFAPhishingResistant, false
	for _, v := range values {
		if l, ok := byACR[v]; ok && (!found || mfaRank[l] < mfaRank[level]) {
			level, found = l, true
		}
	}
	if !found {
		return policy.MFANone
	}
	return level
}

// hasSecondFactor reports whether the amr holds a second factor the Policy
// allows. A recovery code backs up the Account's TOTP factor (the only one
// with recovery codes so far), so it counts where TOTP is allowed.
func hasSecondFactor(amr, allowed []string) bool {
	if slices.Contains(amr, token.AMRRecoveryCode) && slices.Contains(allowed, "totp") {
		return true
	}
	for _, m := range amr {
		if f, ok := factorOf[m]; ok && slices.Contains(allowed, f) {
			return true
		}
	}
	return false
}
