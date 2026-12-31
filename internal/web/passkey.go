package web

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/platformadmin"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/stepup"
)

// Paths of the passkey forms (docs/04 F1, F2, F13). static/passkey.js asks
// the options path for a ceremony, runs it in the browser and posts the
// answer as an ordinary form.
const (
	passkeyLoginPath         = "/login/passkey"
	passkeyLoginOptionsPath  = "/login/passkey/options"        // #nosec G101 -- URL paths, not credentials
	stepUpPasskeyPath        = "/login/stepup/passkey"         // #nosec G101 -- as above; rules 1, 2 and 3: a passkey the Account has
	stepUpPasskeyEnrollPath  = "/login/stepup/passkey/enroll"  // #nosec G101 -- as above
	stepUpPasskeyOptionsPath = "/login/stepup/passkey/options" // #nosec G101 -- as above; for either
)

// passkeyOptionsSuffix ends every options path: seeOther answers those in JSON.
const passkeyOptionsSuffix = "/passkey/options"

// passkeyForm is the passkey part of a page.
type passkeyForm struct {
	Action, Options string // the paths above
	Button          string
	Only            bool // nothing else on the page does it: say so if the browser cannot
}

func passkeyAnswer(r *http.Request, request string) mfa.Answer {
	return mfa.Answer{Request: request, ID: r.PostFormValue("ceremony"), JSON: []byte(r.PostFormValue("credential"))}
}

// writeJSON answers passkey.js.
func writeJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.Error("write passkey answer", "err", err)
	}
}

// passkeyOptions starts a sign-in with a passkey. It asks for no Identifier
// and answers everyone alike.
func (l *Login) passkeyOptions(w http.ResponseWriter, r *http.Request) {
	v, ok := l.posted(w, r)
	if !ok {
		return
	}
	o, err := l.cfg.Passkeys.BeginLogin(r.Context(), v.ar.ID)
	if err != nil {
		l.serverError(w, r, v.lc, "begin passkey login", err)
		return
	}
	writeJSON(w, o)
}

// passkeySubmit signs in with a passkey, in place of both steps.
func (l *Login) passkeySubmit(w http.ResponseWriter, r *http.Request) {
	v, ok := l.posted(w, r)
	if !ok {
		return
	}
	accountID, auth, err := l.checkPasskey(r, v.ar.ID, atClient(v.ar.ClientID))
	switch {
	case errors.Is(err, mfa.ErrPasskey):
		l.identifierForm(v, "", "login.error.passkey")
	case err != nil:
		l.serverError(w, r, v.lc, "verify passkey", err)
	default:
		l.signIn(v, accountID, auth, requestActor(r))
	}
}

// checkPasskey checks the form's answer to BeginLogin(request) and returns
// whose passkey it is. A refused one (mfa.ErrPasskey) is recorded.
func (l *Login) checkPasskey(r *http.Request, request string, at loginAt) (uuid.UUID, primaryAuth, error) {
	pk, err := l.passkeyLogin(r, request, at)
	if err != nil {
		return uuid.Nil, primaryAuth{}, err
	}
	idents, err := l.identifiers(r.Context(), pk.AccountID)
	if err != nil {
		return uuid.Nil, primaryAuth{}, err
	}
	kind := identity.KindEmail
	if i, ok := identity.Preferred(idents, identity.KindPhone); ok && i.Verified() {
		if e, ok := identity.Preferred(idents, identity.KindEmail); !ok || !e.Verified() {
			kind = identity.KindPhone
		}
	}
	return pk.AccountID, primaryAuth{kind: kind, amr: pk.Method, hold: func(tx pgx.Tx) error {
		return l.cfg.Passkeys.Hold(r.Context(), tx, pk.ID)
	}}, nil
}

// passkeyLogin is checkPasskey without the Account's data.
func (l *Login) passkeyLogin(r *http.Request, request string, at loginAt) (mfa.Passkey, error) {
	ctx := r.Context()
	actor := requestActor(r)
	pk, err := l.cfg.Passkeys.Login(ctx, passkeyAnswer(r, request), actor)
	if errors.Is(err, mfa.ErrPasskey) {
		slog.InfoContext(ctx, "passkey login refused", "err", err)
		var subject *uuid.UUID // the Account, if the passkey is known
		if pk.AccountID != uuid.Nil {
			subject = &pk.AccountID
		}
		l.recordFailure(ctx, actor, subject, at, "bad_passkey")
	}
	return pk, err
}

// passkeyStep is the ceremony the step takes a passkey for: one the Account
// has, or a new one. False if it takes none.
func passkeyStep(step stepup.Step) (mfa.Ceremony, bool) {
	switch step.Kind {
	case stepup.Reauthenticate:
		return mfa.CeremonyReauthenticate, step.Passkey
	case stepup.MFAPrompt:
		return mfa.CeremonyFactor, step.Passkey
	case stepup.MFAEnroll:
		return mfa.CeremonyEnroll, step.Passkey
	default:
		return "", false
	}
}

// passkeyForm is the passkey part of the step's page, or nil.
func (v stepUpView) passkeyForm(t map[string]string) *passkeyForm {
	step := v.st.Step
	kind, ok := passkeyStep(step)
	if !ok || v.sent {
		return nil
	}
	f := passkeyForm{Action: stepUpPasskeyPath, Options: stepUpPasskeyOptionsPath, Button: t["passkey_use"],
		Only: kind != mfa.CeremonyReauthenticate && !step.TOTP && !step.SMS}
	if kind == mfa.CeremonyEnroll {
		f.Action, f.Button = stepUpPasskeyEnrollPath, t["passkey_create"]
	}
	return &f
}

// stepUpPasskeyOptions starts the ceremony the session's step needs. When
// it needs none any more, the answer is where to go on ("next", seeOther).
func (l *Login) stepUpPasskeyOptions(w http.ResponseWriter, r *http.Request) {
	v, kind, ok := l.postedPasskey(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var o mfa.Options
	var err error
	if kind == mfa.CeremonyEnroll {
		if !l.mayEnrollPasskey(v) {
			return
		}
		var name string
		if name, err = l.accountName(ctx, v.st.AccountID); err == nil {
			o, err = l.cfg.Passkeys.BeginEnroll(ctx, v.st.AccountID, name, v.st.ID)
		}
	} else {
		o, err = l.cfg.Passkeys.BeginVerify(ctx, kind, v.st.AccountID, v.st.ID)
	}
	if err != nil {
		l.serverError(w, r, v.lc, "begin passkey", err)
		return
	}
	writeJSON(w, o)
}

// postedPasskey checks a passkey form's post and that the step takes one.
func (l *Login) postedPasskey(w http.ResponseWriter, r *http.Request) (stepUpView, mfa.Ceremony, bool) {
	v, ok := l.postedStep(w, r, "")
	if !ok {
		return stepUpView{}, "", false
	}
	kind, ok := passkeyStep(v.st.Step)
	if !ok {
		l.toNextStep(v) // a stale form: show the step that is needed now
		return stepUpView{}, "", false
	}
	return v, kind, true
}

// stepUpPasskey is rules 1, 2 and 3 with a passkey the Account has.
func (l *Login) stepUpPasskey(w http.ResponseWriter, r *http.Request) {
	v, kind, ok := l.postedPasskey(w, r)
	if !ok {
		return
	}
	if kind == mfa.CeremonyEnroll {
		l.toNextStep(v)
		return
	}
	pk, err := l.cfg.Passkeys.Verify(r.Context(), kind, v.st.AccountID, passkeyAnswer(r, v.st.ID), v.actor())
	l.passkeyDone(v, pk, err, kind == mfa.CeremonyReauthenticate)
}

// stepUpPasskeyEnroll is the forced enrollment of rules 2 and 3 with a new
// passkey, which also counts as this session's factor.
func (l *Login) stepUpPasskeyEnroll(w http.ResponseWriter, r *http.Request) {
	v, kind, ok := l.postedPasskey(w, r)
	if !ok {
		return
	}
	if kind != mfa.CeremonyEnroll {
		l.toNextStep(v)
		return
	}
	if !l.mayEnrollPasskey(v) {
		return
	}
	pk, err := l.cfg.Passkeys.Enroll(r.Context(), v.st.AccountID, v.sess.ID, passkeyAnswer(r, v.st.ID), session.DeviceLabel(r.UserAgent()), v.actor())
	l.passkeyDone(v, pk, err, false)
}

// mayEnrollPasskey refuses a Platform Admin, whose passkeys are managed in the
// Platform console.
func (l *Login) mayEnrollPasskey(v stepUpView) bool {
	err := l.cfg.Admin.MayChangePasskeys(v.r.Context(), v.st.AccountID)
	switch {
	case errors.Is(err, platformadmin.ErrIsAdmin):
		l.fail(v.w, http.StatusForbidden, v.lc, "account.error.admin_passkeys")
	case err != nil:
		l.serverError(v.w, v.r, v.lc, "passkey enrollment", err)
	}
	return err == nil
}

// passkeyDone records a verified passkey on the IAM Session, as its primary
// authentication too if reauth, or shows the step again with the error.
func (l *Login) passkeyDone(v stepUpView, pk mfa.Passkey, err error, reauth bool) {
	ctx := v.r.Context()
	if errors.Is(err, mfa.ErrPasskey) {
		slog.InfoContext(ctx, "passkey refused", "err", err)
		l.showStep(v, "login.error.passkey", nil)
		return
	}
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "verify passkey", err)
		return
	}
	if reauth {
		l.reauthenticated(v, pk.Method)
		return
	}
	l.factorDone(v, nil, pk.Method)
}
