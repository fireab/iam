package db

// Advisory lock keys. PostgreSQL's two-key form pg_advisory_xact_lock(ns, key)
// keeps every IAM lock under one namespace, so they cannot collide with each
// other or with locks taken by other software. Add new locks here only.
const (
	// LockNamespace is the first key of every IAM advisory lock.
	LockNamespace int32 = 0x1A4D // "IAM"

	// LockSigningKeys serialises signing key creation and rotation.
	LockSigningKeys int32 = 1
)
