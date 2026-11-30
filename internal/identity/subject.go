package identity

import (
	"errors"
	"strings"

	"github.com/google/uuid"
)

// subjectPrefix marks an Account ID in tokens (docs/05: API IDs carry type
// prefixes, acc_ for Accounts).
const subjectPrefix = "acc_"

// ErrBadSubject is returned for a sub that is not an Account subject.
var ErrBadSubject = errors.New("identity: not an account subject")

// Subject is the OIDC sub of an Account: stable, opaque, never an
// Identifier (an email can change; the subject cannot).
func Subject(accountID uuid.UUID) string { return subjectPrefix + accountID.String() }

// ParseSubject returns the Account ID of a sub.
func ParseSubject(sub string) (uuid.UUID, error) {
	raw, ok := strings.CutPrefix(sub, subjectPrefix)
	if !ok {
		return uuid.Nil, ErrBadSubject
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return uuid.Nil, ErrBadSubject
	}
	return id, nil
}
