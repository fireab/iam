package tenancy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Errors returned for Tenant Attributes. The messages that wrap them name
// the key and what was expected, never the value.
var (
	ErrAttributeNotFound    = errors.New("tenancy: attribute definition not found")
	ErrAttributeExists      = errors.New("tenancy: the tenant already defines that attribute")
	ErrAttributeInUse       = errors.New("tenancy: members have values for the attribute")
	ErrInvalidDefinition    = errors.New("tenancy: invalid attribute definition")
	ErrUnknownAttribute     = errors.New("tenancy: the tenant does not define that attribute")
	ErrInvalidAttribute     = errors.New("tenancy: invalid attribute value")
	ErrMissingAttribute     = errors.New("tenancy: required attribute missing")
	ErrAttributeNotEditable = errors.New("tenancy: members cannot edit that attribute")
)

// AttributeType is the type of a Tenant Attribute's values.
type AttributeType = dbgen.AttrType

// The attribute types.
const (
	AttributeString AttributeType = dbgen.AttrTypeString
	AttributeNumber AttributeType = dbgen.AttrTypeNumber
	AttributeBool   AttributeType = dbgen.AttrTypeBool
	AttributeEnum   AttributeType = dbgen.AttrTypeEnum
	AttributeDate   AttributeType = dbgen.AttrTypeDate // YYYY-MM-DD
)

var attributeTypes = []AttributeType{AttributeString, AttributeNumber, AttributeBool, AttributeEnum, AttributeDate}

// AttributeDef defines one Tenant Attribute.
type AttributeDef struct {
	Key          string // never changes
	Type         AttributeType
	EnumValues   []string // for AttributeEnum only
	Required     bool     // when a Membership is created; it cannot be removed later
	UserEditable bool     // the Member may change it
}

// Attributes are Tenant Attribute values by key: string (also for enum and
// date), bool, or a number (json.Number when read from the database).
type Attributes map[string]any

var attributeKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

const (
	maxAttributeLength = 256 // characters of a string or enum value: they go into tokens
	maxEnumValues      = 100
	maxNumberLength    = 40
)

// validated returns the definition in its stored form (no enum values
// rather than an empty list), or ErrInvalidDefinition.
func (d AttributeDef) validated() (AttributeDef, error) {
	if len(d.EnumValues) == 0 {
		d.EnumValues = nil
	}
	return d, d.validate()
}

func (d AttributeDef) validate() error {
	if !attributeKeyPattern.MatchString(d.Key) {
		return fmt.Errorf("%w: key must be lowercase letters, digits and underscores, starting with a letter (1–63)", ErrInvalidDefinition)
	}
	if !slices.Contains(attributeTypes, d.Type) {
		return fmt.Errorf("%w: %s: unknown type", ErrInvalidDefinition, d.Key)
	}
	if d.Type != AttributeEnum {
		if len(d.EnumValues) > 0 {
			return fmt.Errorf("%w: %s: enum values are for the enum type only", ErrInvalidDefinition, d.Key)
		}
		return nil
	}
	if len(d.EnumValues) == 0 || len(d.EnumValues) > maxEnumValues {
		return fmt.Errorf("%w: %s: an enum has 1–%d values", ErrInvalidDefinition, d.Key, maxEnumValues)
	}
	for i, v := range d.EnumValues {
		if v == "" || !validText(v) || slices.Contains(d.EnumValues[:i], v) {
			return fmt.Errorf("%w: %s: enum values must be distinct, not empty and at most %d characters", ErrInvalidDefinition, d.Key, maxAttributeLength)
		}
	}
	return nil
}

// check reports whether v is a value of the attribute's type.
func (d AttributeDef) check(v any) error {
	ok, want := false, string(d.Type)
	switch d.Type {
	case AttributeString:
		s, isString := v.(string)
		ok, want = isString && validText(s), fmt.Sprintf("a string of at most %d characters", maxAttributeLength)
	case AttributeNumber:
		ok, want = isNumber(v), "a number"
	case AttributeBool:
		_, ok = v.(bool)
		want = "true or false"
	case AttributeEnum:
		s, isString := v.(string)
		ok, want = isString && slices.Contains(d.EnumValues, s), "one of its enum values"
	case AttributeDate:
		s, isString := v.(string)
		_, err := time.Parse(time.DateOnly, s)
		ok, want = isString && err == nil, "a date (YYYY-MM-DD)"
	}
	if !ok {
		return fmt.Errorf("%w: %s must be %s", ErrInvalidAttribute, d.Key, want)
	}
	return nil
}

// validText: jsonb cannot store U+0000.
func validText(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxAttributeLength && !strings.ContainsRune(s, 0)
}

// isNumber accepts numbers that JSON writes in plain decimals: jsonb would
// write 1e300 out in full.
func isNumber(v any) bool {
	switch v.(type) {
	case int, int32, int64, float64, json.Number:
		raw, err := json.Marshal(v) // refuses NaN, infinities and malformed Numbers
		return err == nil && len(raw) <= maxNumberLength && !bytes.ContainsAny(raw, "eE")
	default:
		return false
	}
}

// DefineAttribute adds a Tenant Attribute definition in tx, scoped to the
// Tenant, and audits it. A required one is asked for when a Membership is
// created; Members that already exist keep going without a value.
func DefineAttribute(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, def AttributeDef, by audit.Actor) error {
	def, err := def.validated()
	if err != nil {
		return err
	}
	id := uuid.Must(uuid.NewV7())
	n, err := dbgen.New(tx).InsertAttributeDef(ctx, dbgen.InsertAttributeDefParams{
		ID: id, TenantID: tenantID, Key: def.Key, Type: def.Type, EnumValues: def.EnumValues,
		Required: def.Required, UserEditable: def.UserEditable,
	})
	if err != nil {
		return fmt.Errorf("tenancy: insert attribute definition: %w", err)
	}
	if n == 0 {
		return ErrAttributeExists
	}
	return recordDefinition(ctx, tx, tenantID, id, "attribute.defined", def, by)
}

// ChangeAttribute replaces the definition with def.Key and audits it; the
// same definition changes nothing. Existing values always keep to their
// definition: the type cannot change while a Member has a value, nor an
// enum value go while a Member has it (ErrAttributeInUse).
func ChangeAttribute(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, def AttributeDef, by audit.Actor) error {
	def, err := def.validated()
	if err != nil {
		return err
	}
	q := dbgen.New(tx)
	row, err := lockDefinition(ctx, q, tenantID, def.Key)
	if err != nil {
		return err
	}
	old := definitionFromRow(row)
	if reflect.DeepEqual(old, def) {
		return nil
	}
	inUse := false
	if old.Type != def.Type {
		inUse, err = q.AttributeInUse(ctx, dbgen.AttributeInUseParams{TenantID: tenantID, Key: def.Key})
	} else if gone := slices.DeleteFunc(slices.Clone(old.EnumValues), func(v string) bool { return slices.Contains(def.EnumValues, v) }); len(gone) > 0 {
		inUse, err = q.AttributeValueInUse(ctx, dbgen.AttributeValueInUseParams{TenantID: tenantID, Key: def.Key, Vals: gone})
	}
	if err != nil {
		return fmt.Errorf("tenancy: look for attribute values: %w", err)
	}
	if inUse {
		return fmt.Errorf("%w: %s", ErrAttributeInUse, def.Key)
	}
	if err := q.UpdateAttributeDef(ctx, dbgen.UpdateAttributeDefParams{
		ID: row.ID, Type: def.Type, EnumValues: def.EnumValues, Required: def.Required, UserEditable: def.UserEditable,
	}); err != nil {
		return fmt.Errorf("tenancy: update attribute definition: %w", err)
	}
	return recordDefinition(ctx, tx, tenantID, row.ID, "attribute.changed", def, by)
}

// DeleteAttribute removes a definition and audits it. While a Member has a
// value it is refused (ErrAttributeInUse): data goes only when someone
// removes it.
func DeleteAttribute(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, key string, by audit.Actor) error {
	q := dbgen.New(tx)
	row, err := lockDefinition(ctx, q, tenantID, key)
	if err != nil {
		return err
	}
	inUse, err := q.AttributeInUse(ctx, dbgen.AttributeInUseParams{TenantID: tenantID, Key: key})
	if err != nil {
		return fmt.Errorf("tenancy: look for attribute values: %w", err)
	}
	if inUse {
		return fmt.Errorf("%w: %s", ErrAttributeInUse, key)
	}
	if err := q.DeleteAttributeDef(ctx, row.ID); err != nil {
		return fmt.Errorf("tenancy: delete attribute definition: %w", err)
	}
	return recordDefinition(ctx, tx, tenantID, row.ID, "attribute.deleted", definitionFromRow(row), by)
}

// ListAttributes lists the Tenant's definitions by key.
func ListAttributes(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) ([]AttributeDef, error) {
	rows, err := dbgen.New(tx).ListAttributeDefs(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("tenancy: list attribute definitions: %w", err)
	}
	out := make([]AttributeDef, len(rows))
	for i, r := range rows {
		out[i] = definitionFromRow(r)
	}
	return out, nil
}

func lockDefinition(ctx context.Context, q *dbgen.Queries, tenantID uuid.UUID, key string) (dbgen.TenantAttributeDef, error) {
	row, err := q.LockAttributeDef(ctx, dbgen.LockAttributeDefParams{TenantID: tenantID, Key: key})
	if errors.Is(err, pgx.ErrNoRows) {
		return row, ErrAttributeNotFound
	}
	if err != nil {
		return row, fmt.Errorf("tenancy: lock attribute definition: %w", err)
	}
	return row, nil
}

func definitionFromRow(r dbgen.TenantAttributeDef) AttributeDef {
	return AttributeDef{Key: r.Key, Type: r.Type, EnumValues: r.EnumValues, Required: r.Required, UserEditable: r.UserEditable}
}

func recordDefinition(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, action string, def AttributeDef, by audit.Actor) error {
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &tenantID, Action: action, TargetType: "attribute_definition", TargetID: &id, Result: audit.Success,
		Details: map[string]any{
			"key": def.Key, "type": string(def.Type), "enum_values": append([]string{}, def.EnumValues...),
			"required": def.Required, "user_editable": def.UserEditable,
		},
	}); err != nil {
		return fmt.Errorf("tenancy: %w", err)
	}
	return nil
}

// UpdateAttributes changes a Member's Tenant Attributes in tx, scoped to
// the Tenant, for an administrator: changes holds the new values, nil to
// remove one; the others stay. A required attribute cannot be removed.
// Nothing is written if a change is refused, or if there is none; otherwise
// membership.updated is audited and published with the changed keys (not
// the values: they are personal data, and the audit log cannot forget).
func UpdateAttributes(ctx context.Context, tx pgx.Tx, tenantID, membershipID uuid.UUID, changes Attributes, by audit.Actor) (Membership, error) {
	q := dbgen.New(tx)
	m, err := lockedMembership(q.LockMembershipByID(ctx, dbgen.LockMembershipByIDParams{ID: membershipID, TenantID: tenantID}))
	if err != nil {
		return Membership{}, err
	}
	return updateAttributes(ctx, tx, m, changes, false, by)
}

// UpdateOwnAttributes is UpdateAttributes for the Member's own changes in
// the account portal: only on an active Membership, and only attributes
// that are user_editable (ErrAttributeNotEditable).
func UpdateOwnAttributes(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID, changes Attributes, by audit.Actor) (Membership, error) {
	q := dbgen.New(tx)
	m, err := lockedMembership(q.LockAccountMembership(ctx, dbgen.LockAccountMembershipParams{TenantID: tenantID, AccountID: accountID}))
	if err != nil {
		return Membership{}, err
	}
	if m.Status != MembershipActive {
		return Membership{}, ErrMembershipNotFound
	}
	return updateAttributes(ctx, tx, m, changes, true, by)
}

func lockedMembership(row dbgen.Membership, err error) (Membership, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		return Membership{}, ErrMembershipNotFound
	}
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: lock membership: %w", err)
	}
	return membershipFromRow(row)
}

// updateAttributes applies changes to m, whose row tx has locked; own means
// they are the Member's.
func updateAttributes(ctx context.Context, tx pgx.Tx, m Membership, changes Attributes, own bool, by audit.Actor) (Membership, error) {
	q := dbgen.New(tx)
	defs, err := sharedDefinitions(ctx, q, m.TenantID)
	if err != nil {
		return Membership{}, err
	}
	values := maps.Clone(m.Attributes)
	changed := []string{}
	for _, key := range slices.Sorted(maps.Keys(changes)) {
		def, ok := defs[key]
		v := changes[key]
		switch {
		case !ok:
			return Membership{}, fmt.Errorf("%w: %q", ErrUnknownAttribute, key)
		case own && !def.UserEditable:
			return Membership{}, fmt.Errorf("%w: %s", ErrAttributeNotEditable, key)
		case v == nil && def.Required:
			return Membership{}, fmt.Errorf("%w: %s", ErrMissingAttribute, key)
		case v != nil:
			if err := def.check(v); err != nil {
				return Membership{}, err
			}
		}
		before, had := values[key]
		if had == (v != nil) && (!had || sameValue(before, v)) {
			continue
		}
		changed = append(changed, key)
		if v == nil {
			delete(values, key)
		} else {
			values[key] = v
		}
	}
	if len(changed) == 0 {
		return m, nil
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: encode attributes: %w", err)
	}
	row, err := q.SetMembershipAttributes(ctx, dbgen.SetMembershipAttributesParams{ID: m.ID, Attributes: raw})
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: update attributes: %w", err)
	}
	if m, err = membershipFromRow(row); err != nil {
		return Membership{}, err
	}
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &m.TenantID, Action: "membership.updated", TargetType: "membership", TargetID: &m.ID,
		SubjectAccountID: &m.AccountID, Result: audit.Success, Details: map[string]any{"attributes_changed": changed},
	}); err != nil {
		return Membership{}, fmt.Errorf("tenancy: %w", err)
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &m.TenantID, Type: "membership.updated", Payload: map[string]any{
		"membership_id": m.ID, "account_id": m.AccountID, "attributes_changed": changed,
	}}); err != nil {
		return Membership{}, fmt.Errorf("tenancy: %w", err)
	}
	return m, nil
}

// sameValue compares two checked values of one attribute as JSON.
func sameValue(a, b any) bool {
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

// newAttributes checks the values of a Membership to create and returns
// them as JSON.
func newAttributes(ctx context.Context, q *dbgen.Queries, tenantID uuid.UUID, values Attributes) ([]byte, error) {
	defs, err := sharedDefinitions(ctx, q, tenantID)
	if err != nil {
		return nil, err
	}
	for _, key := range slices.Sorted(maps.Keys(defs)) {
		if defs[key].Required && values[key] == nil {
			return nil, fmt.Errorf("%w: %s", ErrMissingAttribute, key)
		}
	}
	return encodeChecked(defs, values)
}

// attributeFilter checks a listing's filter and returns it as JSON.
func attributeFilter(ctx context.Context, q *dbgen.Queries, tenantID uuid.UUID, values Attributes) ([]byte, error) {
	if len(values) == 0 {
		return []byte("{}"), nil
	}
	rows, err := q.ListAttributeDefs(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("tenancy: list attribute definitions: %w", err)
	}
	return encodeChecked(definitionsByKey(rows), values)
}

// encodeChecked returns values as JSON if each is of its definition's type.
func encodeChecked(defs map[string]AttributeDef, values Attributes) ([]byte, error) {
	for _, key := range slices.Sorted(maps.Keys(values)) {
		def, ok := defs[key]
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnknownAttribute, key)
		}
		if err := def.check(values[key]); err != nil {
			return nil, err
		}
	}
	if values == nil {
		return []byte("{}"), nil
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return nil, fmt.Errorf("tenancy: encode attributes: %w", err)
	}
	return raw, nil
}

// sharedDefinitions are the Tenant's definitions, held as they are until
// tx ends: values checked against them stay valid.
func sharedDefinitions(ctx context.Context, q *dbgen.Queries, tenantID uuid.UUID) (map[string]AttributeDef, error) {
	rows, err := q.ShareAttributeDefs(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("tenancy: read attribute definitions: %w", err)
	}
	return definitionsByKey(rows), nil
}

func definitionsByKey(rows []dbgen.TenantAttributeDef) map[string]AttributeDef {
	defs := make(map[string]AttributeDef, len(rows))
	for _, r := range rows {
		defs[r.Key] = definitionFromRow(r)
	}
	return defs
}

// decodeAttributes reads the column, keeping numbers exact.
func decodeAttributes(raw []byte) (Attributes, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	out := Attributes{}
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("tenancy: decode attributes: %w", err)
	}
	return out, nil
}
