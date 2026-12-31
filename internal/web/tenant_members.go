package web

import (
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/tenancy"
)

// Members, Invitations and Tenant Attributes in the Tenant console.

// memberName is what a Member is called: the profile's name, or an Identifier.
func memberName(m apigen.Member) string {
	if m.Profile.Name != nil {
		return *m.Profile.Name
	}
	if len(m.Identifiers) > 0 {
		return m.Identifiers[0].Value
	}
	return m.Id
}

type memberRow struct {
	apigen.Member
	Shown string
}

type memberListData struct {
	Identifier, Status, Role, Attribute string // the filters, as typed
	Roles                               []clients.AssignableRole
	Rows                                []memberRow
	Next                                string
}

func (l *Login) showMembers(v tenantConsoleView, f tenantFault) {
	q := v.r.URL.Query()
	d := memberListData{Identifier: q.Get("identifier"), Status: q.Get("status"), Role: q.Get("role"), Attribute: q.Get("attribute")}
	var err error
	if d.Roles, err = l.cfg.API.AssignableRoles(v.r.Context()); err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	limit := tenantPageSize
	p := apigen.ListMembersParams{Limit: &limit, Cursor: v.cursor(), Role: v.filter("role"), Attribute: v.filter("attribute")}
	if s := v.filter("status"); s != nil {
		status := apigen.MembershipStatus(*s)
		p.Status = &status
	}
	if s := v.filter("identifier"); s != nil {
		_, value := l.typedIdentifier(*s)
		p.Identifier = &value
	}
	page, err := answer[apigen.ListMembers200JSONResponse](l.cfg.API.ListMembers(v.r.Context(), apigen.ListMembersRequestObject{Params: p}))
	show := func(v tenantConsoleView, f tenantFault) {
		l.tenantSection(v, tenantMembers, "members", "console.nav.members", f, d)
	}
	if err != nil {
		l.tenantRefused(v, err, show)
		return
	}
	for _, m := range page.Data {
		d.Rows = append(d.Rows, memberRow{Member: m, Shown: memberName(m)})
	}
	d.Next = v.nextPage(page.NextCursor)
	show(v, f)
}

// typedIdentifier reads an email address or phone number as people write it.
// What is neither stays as typed, for the operation to refuse.
func (l *Login) typedIdentifier(typed string) (identity.Kind, string) {
	kind, value, err := identity.ParseIdentifier(typed, l.cfg.PhoneRegion)
	if err != nil {
		return kind, typed
	}
	return kind, value
}

// attributeField is one Tenant Attribute in a form.
type attributeField struct {
	apigen.AttributeDefinition
	Value string // as a text
}

// Choices are the values of an enum.
func (f attributeField) Choices() []string {
	if f.EnumValues == nil {
		return nil
	}
	return *f.EnumValues
}

func (l *Login) definitions(v tenantConsoleView) ([]apigen.AttributeDefinition, error) {
	return everyRow(func(limit int, cursor *string) ([]apigen.AttributeDefinition, nullable.Nullable[string], error) {
		page, err := answer[apigen.ListAttributeDefinitions200JSONResponse](l.cfg.API.ListAttributeDefinitions(v.r.Context(),
			apigen.ListAttributeDefinitionsRequestObject{Params: apigen.ListAttributeDefinitionsParams{Limit: &limit, Cursor: cursor}}))
		return page.Data, page.NextCursor, err
	})
}

func attributeFields(defs []apigen.AttributeDefinition, have apigen.TenantAttributes) []attributeField {
	out := make([]attributeField, len(defs))
	for i, d := range defs {
		out[i] = attributeField{AttributeDefinition: d}
		if value, ok := have[d.Key]; ok {
			out[i].Value = attributeText(value)
		}
	}
	return out
}

// attributeText is a value as a form shows it: a text as it is, a number in
// decimals.
func attributeText(value any) string {
	if s, ok := value.(string); ok {
		return s
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(raw)
}

var numberPattern = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)

// attributeValue is the value of what was typed; what does not fit the type
// stays a text, for the operation to refuse.
func attributeValue(d apigen.AttributeDefinition, typed string) any {
	switch {
	case d.Type == apigen.AttributeType(tenancy.AttributeNumber) && numberPattern.MatchString(typed):
		return json.Number(typed)
	case d.Type == apigen.AttributeType(tenancy.AttributeBool) && (typed == "true" || typed == "false"):
		return typed == "true"
	}
	return typed
}

type memberData struct {
	apigen.Member
	Shown      string
	Own        bool // the Tenant Admin themselves
	Pending    bool
	Suspended  bool
	Grants     []apigen.Grant
	Fields     []attributeField
	Assignable []clients.AssignableRole // that the Member does not have
}

func (l *Login) showMember(v tenantConsoleView, f tenantFault) {
	ctx := v.r.Context()
	m, err := answer[apigen.GetMember200JSONResponse](l.cfg.API.GetMember(ctx, apigen.GetMemberRequestObject{Mem: v.id()}))
	d := memberData{Member: m.Body, Shown: memberName(m.Body), Pending: m.Body.Status == "pending", Suspended: m.Body.Status == "suspended",
		Own: m.Body.AccountId != nil && *m.Body.AccountId == "acc_"+v.c.AccountID.String()}
	if err == nil {
		d.Grants, err = everyRow(func(limit int, cursor *string) ([]apigen.Grant, nullable.Nullable[string], error) {
			page, err := answer[apigen.ListMemberGrants200JSONResponse](l.cfg.API.ListMemberGrants(ctx,
				apigen.ListMemberGrantsRequestObject{Mem: v.id(), Params: apigen.ListMemberGrantsParams{Limit: &limit, Cursor: cursor}}))
			return page.Data, page.NextCursor, err
		})
	}
	var defs []apigen.AttributeDefinition
	if err == nil {
		defs, err = l.definitions(v)
	}
	if err == nil {
		d.Assignable, err = l.cfg.API.AssignableRoles(ctx)
	}
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	d.Fields = attributeFields(defs, m.Body.Attributes)
	d.Assignable = slices.DeleteFunc(d.Assignable, func(r clients.AssignableRole) bool {
		return slices.ContainsFunc(m.Body.Roles, func(has apigen.RoleSummary) bool { return has.Id == "rol_"+r.ID.String() })
	})
	l.tenantSection(v, tenantMembers, "member", "console.member.title", f, d)
}

func (v tenantConsoleView) memberDone(what string) string {
	return v.url(tenantMembers, v.id()) + "?done=" + what
}

func (l *Login) memberUpdate(v tenantConsoleView, b apigen.MemberUpdate) (string, error) {
	_, err := l.cfg.API.UpdateMember(v.r.Context(), apigen.UpdateMemberRequestObject{Mem: v.id(), Params: apigen.UpdateMemberParams{IfMatch: v.etag()}, Body: &b})
	return v.memberDone("member_updated"), err
}

func (l *Login) memberStatus(v tenantConsoleView) (string, error) {
	status := apigen.MemberUpdateStatus(v.r.PostFormValue("status"))
	return l.memberUpdate(v, apigen.MemberUpdate{Status: &status})
}

// memberAttributes changes what is different from what the Member has.
func (l *Login) memberAttributes(v tenantConsoleView) (string, error) {
	m, err := answer[apigen.GetMember200JSONResponse](l.cfg.API.GetMember(v.r.Context(), apigen.GetMemberRequestObject{Mem: v.id()}))
	if err != nil {
		return "", err
	}
	defs, err := l.definitions(v)
	if err != nil {
		return "", err
	}
	change := map[string]*any{}
	for _, f := range attributeFields(defs, m.Body.Attributes) {
		field := "attr." + f.Key
		typed := v.text(field)
		if !v.r.PostForm.Has(field) || typed == f.Value {
			continue
		}
		change[f.Key] = nil // removes it
		if typed != "" {
			value := attributeValue(f.AttributeDefinition, typed)
			change[f.Key] = &value
		}
	}
	if len(change) == 0 {
		return v.memberDone("member_updated"), nil
	}
	return l.memberUpdate(v, apigen.MemberUpdate{Attributes: &change})
}

func (l *Login) memberRoleAssign(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.AssignRole(v.r.Context(), apigen.AssignRoleRequestObject{Mem: v.id(), Body: &apigen.RoleAssignment{RoleId: v.text("role")}})
	return v.memberDone("member_updated"), err
}

func (l *Login) memberRoleUnassign(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.UnassignRole(v.r.Context(), apigen.UnassignRoleRequestObject{Mem: v.id(), Rol: v.text("role")})
	return v.memberDone("member_updated"), err
}

func (l *Login) memberRevoke(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.RevokeMemberGrants(v.r.Context(), apigen.RevokeMemberGrantsRequestObject{Mem: v.id()})
	return v.memberDone("sessions_revoked"), err
}

func (l *Login) memberRemove(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.RemoveMember(v.r.Context(), apigen.RemoveMemberRequestObject{Mem: v.id()})
	return v.url(tenantMembers) + "?done=member_removed", err
}

func (l *Login) memberAdmin(v tenantConsoleView) (string, error) {
	admin, done := v.r.PostFormValue("admin") == "yes", "admin_revoked"
	if admin {
		done = "admin_granted"
	}
	return v.memberDone(done), l.cfg.API.SetTenantAdmin(v.r.Context(), v.id(), v.etag(), admin)
}

// Invitations.

type invitationRow struct {
	apigen.Invitation
	Expires, Sent string
}

type invitationData struct {
	Status  string
	Rows    []invitationRow
	Next    string
	Methods []string // that the Tenant Policy allows
	Default string
	Roles   []clients.AssignableRole
	Fields  []attributeField
}

func (l *Login) showInvitations(v tenantConsoleView, f tenantFault) {
	ctx := v.r.Context()
	d := invitationData{Status: v.r.URL.Query().Get("status")}
	pol, _, err := l.savedPolicy(v)
	if err == nil {
		onboarding := policy.Defaults().Onboarding
		d.Methods, d.Default = onboarding.AllowedMethods, *onboarding.DefaultMethod
		if o := pol.Onboarding; o != nil {
			if o.AllowedMethods != nil {
				d.Methods = o.AllowedMethods
			}
			if o.DefaultMethod != nil {
				d.Default = *o.DefaultMethod
			}
		}
		d.Roles, err = l.cfg.API.AssignableRoles(ctx)
	}
	if err == nil {
		var defs []apigen.AttributeDefinition
		defs, err = l.definitions(v)
		d.Fields = attributeFields(defs, nil)
	}
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	limit := tenantPageSize
	p := apigen.ListInvitationsParams{Limit: &limit, Cursor: v.cursor()}
	if d.Status != "" {
		status := apigen.ListInvitationsParamsStatus(d.Status)
		p.Status = &status
	}
	page, err := answer[apigen.ListInvitations200JSONResponse](l.cfg.API.ListInvitations(ctx, apigen.ListInvitationsRequestObject{Params: p}))
	show := func(v tenantConsoleView, f tenantFault) {
		l.tenantSection(v, tenantInvitations, "invitations", "console.nav.invitations", f, d)
	}
	if err != nil {
		l.tenantRefused(v, err, show)
		return
	}
	for _, i := range page.Data {
		row := invitationRow{Invitation: i, Expires: shownTime(i.ExpiresAt)}
		if sent, err := i.LastSentAt.Get(); err == nil {
			row.Sent = shownTime(sent)
		}
		d.Rows = append(d.Rows, row)
	}
	d.Next = v.nextPage(page.NextCursor)
	show(v, f)
}

// userCreate adds a person. What it answers never depends on whether they had
// an Account.
func (l *Login) userCreate(v tenantConsoleView) (string, error) {
	defs, err := l.definitions(v)
	if err != nil {
		return "", err
	}
	kind, value := l.typedIdentifier(v.text("identifier"))
	attributes, roles := apigen.TenantAttributes{}, choices[string](v, "roles")
	for _, d := range defs {
		if typed := v.text("attr." + d.Key); typed != "" {
			attributes[d.Key] = attributeValue(d, typed)
		}
	}
	b := apigen.UserCreate{Identifier: apigen.Identifier{Kind: apigen.IdentifierKind(kind), Value: value}, Attributes: &attributes, Roles: &roles,
		Profile: &apigen.Profile{Name: v.given("name"), GivenName: v.given("given_name"), FamilyName: v.given("family_name")}, TempPassword: v.given("temp_password")}
	if s := v.given("method"); s != nil {
		method := apigen.OnboardingMethod(*s)
		b.OnboardingMethod = &method
	}
	if s := v.given("locale"); s != nil {
		locale := apigen.ProfileLocale(*s)
		b.Profile.Locale = &locale
	}
	_, err = l.cfg.API.CreateUser(v.r.Context(), apigen.CreateUserRequestObject{Body: &b})
	return v.url(tenantInvitations) + "?done=invited", err
}

func (l *Login) invitationResend(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.ResendInvitation(v.r.Context(), apigen.ResendInvitationRequestObject{Inv: v.id()})
	return v.url(tenantInvitations) + "?done=resent", err
}

func (l *Login) invitationCancel(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.CancelInvitation(v.r.Context(), apigen.CancelInvitationRequestObject{Inv: v.id()})
	return v.url(tenantInvitations) + "?done=cancelled", err
}

// Tenant Attributes.

func (l *Login) showAttributes(v tenantConsoleView, f tenantFault) {
	defs, err := l.definitions(v)
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	d := struct {
		Fields []attributeField
		Types  []string
	}{Fields: attributeFields(defs, nil)}
	for _, t := range []tenancy.AttributeType{tenancy.AttributeString, tenancy.AttributeNumber, tenancy.AttributeBool, tenancy.AttributeEnum, tenancy.AttributeDate} {
		d.Types = append(d.Types, string(t))
	}
	l.tenantSection(v, tenantAttributes, "attributes", "console.nav.attributes", f, d)
}

// enumValues are the lines of a field; nil if there are none. A value may
// have spaces.
func (v tenantConsoleView) enumValues() *[]string {
	var out []string
	for line := range strings.Lines(v.r.PostFormValue("enum_values")) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	if out == nil {
		return nil
	}
	return &out
}

func (l *Login) attributeCreate(v tenantConsoleView) (string, error) {
	required, editable := v.checked("required"), v.checked("user_editable")
	_, err := l.cfg.API.CreateAttributeDefinition(v.r.Context(), apigen.CreateAttributeDefinitionRequestObject{Body: &apigen.AttributeDefinitionCreate{
		Key: v.text("key"), Type: apigen.AttributeType(v.text("type")), EnumValues: v.enumValues(), Required: &required, UserEditable: &editable}})
	return v.url(tenantAttributes) + "?done=saved", err
}

func (l *Login) attributeUpdate(v tenantConsoleView) (string, error) {
	required, editable := v.checked("required"), v.checked("user_editable")
	_, err := l.cfg.API.UpdateAttributeDefinition(v.r.Context(), apigen.UpdateAttributeDefinitionRequestObject{Atr: v.id(),
		Params: apigen.UpdateAttributeDefinitionParams{IfMatch: v.etag()},
		Body:   &apigen.AttributeDefinitionUpdate{EnumValues: v.enumValues(), Required: &required, UserEditable: &editable}})
	return v.url(tenantAttributes) + "?done=saved", err
}

func (l *Login) attributeDelete(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.DeleteAttributeDefinition(v.r.Context(), apigen.DeleteAttributeDefinitionRequestObject{Atr: v.id()})
	return v.url(tenantAttributes) + "?done=deleted", err
}

// The audit log of the Tenant.

type tenantAuditData struct {
	Actor, Subject, Action, Result, From, To string // the filters, as typed
	Rows                                     []auditRow
	Next                                     string
	CSV, JSON                                string // the same events as a file
}

// auditParams are the filters of the address, the last day included.
func (v tenantConsoleView) auditParams() (apigen.ListAuditEventsParams, bool) {
	limit := tenantPageSize
	p := apigen.ListAuditEventsParams{Limit: &limit, Cursor: v.cursor(), Action: v.filter("action"), Actor: v.filter("actor"), Subject: v.filter("subject")}
	if s := v.filter("result"); s != nil {
		result := apigen.ListAuditEventsParamsResult(*s)
		p.Result = &result
	}
	from, okFrom := day(v.r.URL.Query().Get("from"))
	to, okTo := day(v.r.URL.Query().Get("to"))
	if !from.IsZero() {
		p.From = &from
	}
	if !to.IsZero() {
		to = to.AddDate(0, 0, 1)
		p.To = &to
	}
	return p, okFrom && okTo
}

func (l *Login) showTenantAudit(v tenantConsoleView, f tenantFault) {
	q := v.r.URL.Query()
	d := tenantAuditData{Actor: q.Get("actor"), Subject: q.Get("subject"), Action: q.Get("action"), Result: q.Get("result"), From: q.Get("from"), To: q.Get("to")}
	file := func(format string) string {
		out := maps.Clone(q)
		out.Del("cursor")
		out.Set("format", format)
		return v.url(tenantAudit, "export") + "?" + out.Encode()
	}
	d.CSV, d.JSON = file("csv"), file("json")
	show := func(v tenantConsoleView, f tenantFault) {
		l.tenantSection(v, tenantAudit, "audit", "console.nav.audit", f, d)
	}
	p, ok := v.auditParams()
	if !ok {
		show(v, tenantFault{Text: msg(v.lc, "platform.error.filter", nil)})
		return
	}
	page, err := answer[apigen.ListAuditEvents200JSONResponse](l.cfg.API.ListAuditEvents(v.r.Context(), apigen.ListAuditEventsRequestObject{Params: p}))
	if err != nil {
		l.tenantRefused(v, err, show)
		return
	}
	for _, e := range page.Data {
		d.Rows = append(d.Rows, tenantAuditRow(e))
	}
	d.Next = v.nextPage(page.NextCursor)
	show(v, f)
}

func tenantAuditRow(e apigen.AuditEvent) auditRow {
	text := func(n nullable.Nullable[string]) string {
		s, _ := n.Get() // null is empty
		return s
	}
	out := auditRow{At: shownSecond(e.OccurredAt), Action: e.Action, Actor: strings.TrimSpace(string(e.Actor.Type) + " " + text(e.Actor.Id)),
		Subject: text(e.SubjectAccountId), Reason: text(e.Reason), IP: text(e.Ip), Failed: e.Result == "failure"}
	if t, err := e.Target.Get(); err == nil {
		out.Target = strings.TrimSpace(t.Type + " " + text(t.Id))
	}
	if len(e.Details) > 0 {
		if raw, err := json.Marshal(e.Details); err == nil {
			out.Details = string(raw)
		}
	}
	return out
}

// tenantAuditExport sends the events the filters select as a file.
func (l *Login) tenantAuditExport(v tenantConsoleView, _ tenantFault) {
	p, ok := v.auditParams()
	if !ok {
		seeOther(v.w, v.r, l.origin+v.url(tenantAudit)+"?"+url.Values{"from": {v.r.URL.Query().Get("from")}, "to": {v.r.URL.Query().Get("to")}}.Encode())
		return
	}
	out, err := l.cfg.API.ExportAuditEvents(v.r.Context(), apigen.ExportAuditEventsRequestObject{Params: apigen.ExportAuditEventsParams{
		Format: apigen.ExportAuditEventsParamsFormat(v.r.URL.Query().Get("format")), From: p.From, To: p.To, Action: p.Action, Actor: p.Actor, Subject: p.Subject,
		Result: (*apigen.ExportAuditEventsParamsResult)(p.Result)}})
	if err == nil {
		err = out.VisitExportAuditEventsResponse(v.w)
	}
	if err != nil {
		l.tenantRefused(v, err, l.showTenantAudit)
	}
}
