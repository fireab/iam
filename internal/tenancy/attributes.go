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
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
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

// AttributeError is a refusal that is about one Tenant Attribute.
type AttributeError struct {
	Key    string
	Reason error  // ErrUnknownAttribute, ErrInvalidAttribute or ErrMissingAttribute
	Want   string // what a valid value is, for ErrInvalidAttribute
}

func (e *AttributeError) Error() string {
	if e.Want != "" {
		return fmt.Sprintf("%v: %s must be %s", e.Reason, e.Key, e.Want)
	}
	return fmt.Sprintf("%v: %q", e.Reason, e.Key)
}

func (e *AttributeError) Unwrap() error { return e.Reason }

// DefinitionError is ErrInvalidDefinition for one member of a definition.
type DefinitionError struct{ Field, Message string }

func (e *DefinitionError) Error() string {
	return fmt.Sprintf("%v: %s %s", ErrInvalidDefinition, e.Field, e.Message)
}

func (e *DefinitionError) Unwrap() error { return ErrInvalidDefinition }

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

// ValidAttributeKey reports whether key could be a Tenant Attribute's.
func ValidAttributeKey(key string) bool { return attributeKeyPattern.MatchString(key) }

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
	if !ValidAttributeKey(d.Key) {
		return &DefinitionError{"key", "must be lowercase letters, digits and underscores, starting with a letter (1–63)"}
	}
	if !slices.Contains(attributeTypes, d.Type) {
		return &DefinitionError{"type", "must be string, number, bool, enum or date"}
	}
	if d.Type != AttributeEnum {
		if len(d.EnumValues) > 0 {
			return &DefinitionError{"enum_values", "are for the enum type only"}
		}
		return nil
	}
	if len(d.EnumValues) == 0 || len(d.EnumValues) > maxEnumValues {
		return &DefinitionError{"enum_values", fmt.Sprintf("must have 1–%d items", maxEnumValues)}
	}
	for i, v := range d.EnumValues {
		if v == "" || !validText(v) || slices.Contains(d.EnumValues[:i], v) {
			return &DefinitionError{"enum_values", fmt.Sprintf("must be distinct, not empty and at most %d characters", maxAttributeLength)}
		}
	}
	return nil
}

// accept returns v as it is stored (numbers in plain decimals), or
// ErrInvalidAttribute if it is not a value of the attribute's type.
func (d AttributeDef) accept(v any) (any, error) {
	ok, want := false, string(d.Type)
	switch d.Type {
	case AttributeString:
		s, isString := v.(string)
		ok, want = isString && s != "" && validText(s), fmt.Sprintf("a string of 1–%d characters", maxAttributeLength)
	case AttributeNumber:
		v, ok = plainNumber(v)
		want = "a number"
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
		return nil, &AttributeError{Key: d.Key, Reason: ErrInvalidAttribute, Want: want}
	}
	return v, nil
}

// validText: jsonb cannot store U+0000.
func validText(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxAttributeLength && !strings.ContainsRune(s, 0)
}

// plainNumber returns a number in plain decimals, as jsonb stores it.
// Exponents are refused in a json.Number: jsonb would write 1e300 out in
// full.
func plainNumber(v any) (json.Number, bool) {
	var s string
	switch n := v.(type) {
	case int:
		s = strconv.Itoa(n)
	case int64:
		s = strconv.FormatInt(n, 10)
	case float64:
		s = strconv.FormatFloat(n, 'f', -1, 64)
	case json.Number:
		s = string(n)
	default:
		return "", false
	}
	if len(s) > maxNumberLength || strings.ContainsAny(s, "eE") || !json.Valid([]byte(s)) {
		return "", false
	}
	f, err := strconv.ParseFloat(s, 64) // also refuses what is JSON but no number
	if err != nil {
		return "", false
	}
	if f == 0 && strings.Trim(s, "-0.") == "" {
		s = strings.TrimPrefix(s, "-") // jsonb has no negative zero
	}
	return json.Number(s), true
}

// PlainNumber reports whether n is a number an attribute could hold.
func PlainNumber(n json.Number) bool { _, ok := plainNumber(n); return ok }

// DefineAttribute adds a Tenant Attribute definition in tx, scoped to the
// Tenant, and audits it. A required one is asked for when a Membership is
// created; Members that already exist keep going without a value. Values
// left without a definition (a migration rolled back) are never adopted:
// ErrAttributeInUse.
func DefineAttribute(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, def AttributeDef, by audit.Actor) (uuid.UUID, error) {
	def, err := def.validated()
	if err != nil {
		return uuid.Nil, err
	}
	q := dbgen.New(tx)
	id := uuid.Must(uuid.NewV7())
	n, err := q.InsertAttributeDef(ctx, dbgen.InsertAttributeDefParams{
		ID: id, TenantID: tenantID, Key: def.Key, Type: def.Type, EnumValues: def.EnumValues,
		Required: def.Required, UserEditable: def.UserEditable,
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("tenancy: insert attribute definition: %w", err)
	}
	if n == 0 {
		return uuid.Nil, ErrAttributeExists
	}
	inUse, err := q.AttributeInUse(ctx, dbgen.AttributeInUseParams{TenantID: tenantID, Key: def.Key})
	if err != nil {
		return uuid.Nil, fmt.Errorf("tenancy: look for attribute values: %w", err)
	}
	if inUse {
		return uuid.Nil, fmt.Errorf("%w: %s", ErrAttributeInUse, def.Key)
	}
	return id, recordDefinition(ctx, tx, tenantID, id, "attribute.defined", definitionDetails(def), by)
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
		ID: row.ID, TenantID: tenantID, Type: def.Type, EnumValues: def.EnumValues, Required: def.Required, UserEditable: def.UserEditable,
	}); err != nil {
		return fmt.Errorf("tenancy: update attribute definition: %w", err)
	}
	details := definitionDetails(def)
	details["before"] = definitionDetails(old)
	return recordDefinition(ctx, tx, tenantID, row.ID, "attribute.changed", details, by)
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
	if err := q.DeleteAttributeDef(ctx, dbgen.DeleteAttributeDefParams{ID: row.ID, TenantID: tenantID}); err != nil {
		return fmt.Errorf("tenancy: delete attribute definition: %w", err)
	}
	return recordDefinition(ctx, tx, tenantID, row.ID, "attribute.deleted", definitionDetails(definitionFromRow(row)), by)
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

// AttributeDefinition is a definition as stored.
type AttributeDefinition struct {
	AttributeDef
	ID        uuid.UUID
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

func storedDefinition(r dbgen.TenantAttributeDef) AttributeDefinition {
	return AttributeDefinition{definitionFromRow(r), r.ID, r.Version, r.CreatedAt.Time, r.UpdatedAt.Time}
}

// ListAttributeDefinitions lists a page of the Tenant's definitions by ID.
func ListAttributeDefinitions(ctx context.Context, tx pgx.Tx, tenantID, after uuid.UUID, limit int32) ([]AttributeDefinition, error) {
	return readDefinitions(ctx, tx, dbgen.ListAttributeDefsPageParams{TenantID: tenantID, After: after, PageSize: limit})
}

// GetAttributeDefinition returns one of the Tenant's definitions, or
// ErrAttributeNotFound.
func GetAttributeDefinition(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (AttributeDefinition, error) {
	rows, err := readDefinitions(ctx, tx, dbgen.ListAttributeDefsPageParams{TenantID: tenantID, PageSize: 1, ID: uuid.NullUUID{UUID: id, Valid: true}})
	if err != nil {
		return AttributeDefinition{}, err
	}
	if len(rows) == 0 {
		return AttributeDefinition{}, ErrAttributeNotFound
	}
	return rows[0], nil
}

func readDefinitions(ctx context.Context, tx pgx.Tx, p dbgen.ListAttributeDefsPageParams) ([]AttributeDefinition, error) {
	rows, err := dbgen.New(tx).ListAttributeDefsPage(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("tenancy: list attribute definitions: %w", err)
	}
	out := make([]AttributeDefinition, len(rows))
	for i, r := range rows {
		out[i] = storedDefinition(r)
	}
	return out, nil
}

// LockAttributeDefinition is GetAttributeDefinition for a change: it waits
// for value writes that hold the definition.
func LockAttributeDefinition(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (AttributeDefinition, error) {
	r, err := dbgen.New(tx).LockAttributeDefByID(ctx, dbgen.LockAttributeDefByIDParams{TenantID: tenantID, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return AttributeDefinition{}, ErrAttributeNotFound
	}
	if err != nil {
		return AttributeDefinition{}, fmt.Errorf("tenancy: lock attribute definition: %w", err)
	}
	return storedDefinition(r), nil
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

func definitionDetails(d AttributeDef) map[string]any {
	return map[string]any{
		"key": d.Key, "type": string(d.Type), "enum_values": append([]string{}, d.EnumValues...),
		"required": d.Required, "user_editable": d.UserEditable,
	}
}

// recordDefinition audits a definition change. It is configuration, not a
// webhook event (docs/03 §9 lists those).
func recordDefinition(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, action string, details map[string]any, by audit.Actor) error {
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &tenantID, Action: action, TargetType: "attribute_definition", TargetID: &id, Result: audit.Success,
		Details: details,
	}); err != nil {
		return fmt.Errorf("tenancy: %w", err)
	}
	return nil
}

// UpdateAttributes changes a Member's Tenant Attributes in tx, scoped to
// the Tenant, for a Tenant Admin or Service Client: changes holds the new
// values, nil to remove one; the others stay. A required attribute cannot
// be removed. Nothing is written if a change is refused, or if there is
// none; otherwise membership.updated is audited and published with the
// changed keys (not the values: they are personal data, and the audit log
// cannot forget). In a transaction with other audited steps, call it first:
// it takes the definitions' locks before the audit chain's, as definition
// changes do.
func UpdateAttributes(ctx context.Context, tx pgx.Tx, tenantID, membershipID uuid.UUID, changes Attributes, by audit.Actor) (Membership, error) {
	q := dbgen.New(tx)
	m, err := lockedMembership(q.LockMembershipByID(ctx, dbgen.LockMembershipByIDParams{ID: membershipID, TenantID: tenantID}))
	if err != nil {
		return Membership{}, err
	}
	return updateAttributes(ctx, tx, m, changes, false, by)
}

// UpdateOwnAttributes is UpdateAttributes for the Member's own changes in
// the account portal: only in an active Tenant, on an active Membership,
// and only attributes that are user_editable (ErrAttributeNotEditable).
func UpdateOwnAttributes(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID, changes Attributes, by audit.Actor) (Membership, error) {
	q := dbgen.New(tx)
	m, err := lockedMembership(q.LockActiveMembership(ctx, dbgen.LockActiveMembershipParams{TenantID: tenantID, AccountID: accountID}))
	if err != nil {
		return Membership{}, err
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
	defs, err := heldDefinitions(ctx, q, m.TenantID)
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
			return Membership{}, &AttributeError{Key: key, Reason: ErrUnknownAttribute}
		case own && !def.UserEditable:
			return Membership{}, fmt.Errorf("%w: %s", ErrAttributeNotEditable, key)
		case v == nil && def.Required:
			return Membership{}, &AttributeError{Key: key, Reason: ErrMissingAttribute}
		case v != nil:
			if v, err = def.accept(v); err != nil {
				return Membership{}, err
			}
		}
		before, had := values[key]
		if had == (v != nil) && (!had || before == v) {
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
	row, err := q.SetMembershipAttributes(ctx, dbgen.SetMembershipAttributesParams{ID: m.ID, TenantID: m.TenantID, Attributes: raw})
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: update attributes: %w", err)
	}
	if m, err = membershipFromRow(row); err != nil {
		return Membership{}, err
	}
	return m, membershipUpdated(ctx, tx, m, "attributes_changed", changed, by)
}

// newAttributes checks the values of a Membership to create and returns
// them as JSON.
func newAttributes(ctx context.Context, q *dbgen.Queries, tenantID uuid.UUID, values Attributes) ([]byte, error) {
	defs, err := heldDefinitions(ctx, q, tenantID)
	if err != nil {
		return nil, err
	}
	for _, key := range slices.Sorted(maps.Keys(defs)) {
		if defs[key].Required && values[key] == nil {
			return nil, &AttributeError{Key: key, Reason: ErrMissingAttribute}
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
	accepted := Attributes{}
	for _, key := range slices.Sorted(maps.Keys(values)) {
		def, ok := defs[key]
		if !ok {
			return nil, &AttributeError{Key: key, Reason: ErrUnknownAttribute}
		}
		v, err := def.accept(values[key])
		if err != nil {
			return nil, err
		}
		accepted[key] = v
	}
	raw, err := json.Marshal(accepted)
	if err != nil {
		return nil, fmt.Errorf("tenancy: encode attributes: %w", err)
	}
	return raw, nil
}

// heldDefinitions are the Tenant's definitions, held as they are until
// tx ends: values checked against them stay valid.
func heldDefinitions(ctx context.Context, q *dbgen.Queries, tenantID uuid.UUID) (map[string]AttributeDef, error) {
	rows, err := q.HoldAttributeDefs(ctx, tenantID)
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
