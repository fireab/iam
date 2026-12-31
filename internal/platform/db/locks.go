package db

// Advisory lock keys. PostgreSQL's two-key form pg_advisory_xact_lock(ns, key)
// keeps every IAM lock under one namespace, so they cannot collide with each
// other or with locks taken by other software. Add new locks here only.
//
// Locks per row of data that has no row yet to lock (claim mappings, a
// Tenant's webhook endpoints, ...) use the one-key form instead, with
// hashtextextended over a text that starts with what it locks.
const (
	// LockNamespace is the first key of every IAM advisory lock.
	LockNamespace int32 = 0x1A4D // "IAM"

	// LockSigningKeys serialises signing key creation and rotation.
	LockSigningKeys int32 = 1

	// Scheduled worker jobs: one lock per job, taken with try-lock.
	LockJobAuditPartitions int32 = 2
	LockJobOutboxPurge     int32 = 3
	LockJobAssertionPurge  int32 = 4
	LockJobIdempotency     int32 = 5
	LockJobInvitations     int32 = 6
	LockJobWebhookPurge    int32 = 7
	LockJobAuditRetention  int32 = 8
	LockJobSessionPurge    int32 = 9
	LockJobSMSUsagePurge   int32 = 10
	LockJobAccountPurge    int32 = 11
	LockJobOrphans         int32 = 12
	LockJobTenantPurge     int32 = 13

	// LockPlatformAdmins serialises changes that could leave no Platform Admin.
	LockPlatformAdmins int32 = 14

	// LockNamespaceAudit is the namespace of per-chain audit locks; the
	// second key is hashtext(chain_key), so chains get their own space.
	LockNamespaceAudit int32 = 0x1A4E
)
