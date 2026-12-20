package backchannel

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/session"
)

// TestHandleRefusesAndSkips: a malformed or tenantless event is an error
// (retried, then dead-lettered); a Client that no longer exists is skipped
// without signing or sending anything (no signer is configured).
func TestHandleRefusesAndSkips(t *testing.T) {
	d := dbtest.New(t)
	s := New(d.Pool, nil, "https://iam.test")
	tenant := uuid.New()
	gone, _ := json.Marshal(session.BackchannelLogout{GrantID: uuid.New(), SessionID: uuid.New(), AccountID: uuid.New(), ClientRowID: uuid.New()})
	for name, c := range map[string]struct {
		d       events.Delivery
		wantErr bool
	}{
		"malformed":   {events.Delivery{TenantID: &tenant, Payload: json.RawMessage(`{"grant_id":1}`)}, true},
		"no tenant":   {events.Delivery{Payload: gone}, true},
		"client gone": {events.Delivery{TenantID: &tenant, Payload: gone}, false},
	} {
		err := d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
			return s.Handle(context.Background(), tx, c.d)
		})
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err = %v, want error %v", name, err, c.wantErr)
		}
	}
}
