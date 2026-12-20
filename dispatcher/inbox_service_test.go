package dispatcher

import (
	"context"
	"errors"
	"testing"

	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
)

// inboxTx records the inserts made through a bound catalog.
type inboxTx struct {
	port.TxQueryService
	catalogID string
	inserts   [][]any
}

func (t *inboxTx) QueryService(catalogID string, _ map[string]string) port.QueryService {
	t.catalogID = catalogID
	return t
}

func (t *inboxTx) GenID() int64 { return 0 }

func (t *inboxTx) Query(_ context.Context, name string, args ...any) (*model.QueryResult, error) {
	if name != qInboxInsert {
		return nil, errors.New("unexpected query " + name)
	}
	t.inserts = append(t.inserts, args)
	return &model.QueryResult{Rows: [][]any{{int64(7)}}}, nil
}

type plainTx struct{ port.TxQueryService }

func TestInboxAddTxWritesThroughTheCallersTransaction(t *testing.T) {
	ctx := context.Background()
	s := &InboxService{}
	tx := &inboxTx{}
	id, err := s.AddTx(ctx, tx, 5, "otp", "Title", "Body", map[string]string{"k": "v"})
	if err != nil || id != 7 || tx.catalogID != "inbox" || len(tx.inserts) != 1 {
		t.Fatalf("id=%d err=%v catalog=%q inserts=%d", id, err, tx.catalogID, len(tx.inserts))
	}
	if got := tx.inserts[0]; got[0] != 5 || got[2] != "Title" || got[4] != `{"k":"v"}` {
		t.Fatalf("insert args = %v", got)
	}
	if _, err := s.AddTx(ctx, tx, 0, "", "Title", "", nil); err == nil || len(tx.inserts) != 1 {
		t.Fatalf("invalid user: err=%v inserts=%d", err, len(tx.inserts))
	}
	if _, err := s.AddTx(ctx, plainTx{}, 5, "", "Title", "", nil); !errors.Is(err, ErrInboxTxCatalog) {
		t.Fatalf("transaction without a catalog: %v", err)
	}
}
