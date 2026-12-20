package data

import (
	"context"
	"testing"

	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
)

type recordedChanges struct {
	port.TableLogger
	changes []*model.TableChangeLog
}

func (l *recordedChanges) LogChange(_ context.Context, c *model.TableChangeLog) error {
	l.changes = append(l.changes, c)
	return nil
}

type changeRepo struct {
	port.DatabaseRepository
	pool *recordedChanges
}

func (r changeRepo) GetTableDefinition(name string) *model.TableDefinition {
	return &model.TableDefinition{TableName: name, LogChanges: name == "logged"}
}

func (r changeRepo) ChangeLog() port.TableLogger {
	if r.pool == nil {
		return nil
	}
	return r.pool
}

type changeTx struct {
	port.QueryService
	bound *recordedChanges
}

func (t changeTx) ChangeLog() port.TableLogger { return t.bound }

func TestChangeRecorder(t *testing.T) {
	ctx := context.Background()
	pool, bound := &recordedChanges{}, &recordedChanges{}
	recorder := ChangeRecorder{DB: changeRepo{pool: pool}}
	update := []any{"7/a", `{"endda":null}`, `{"endda":"t"}`}

	if err := recorder.Record(ctx, changeTx{bound: bound}, "logged", model.ChangeUpdate, 3, 9, update); err != nil {
		t.Fatal(err)
	}
	if len(pool.changes) != 0 || len(bound.changes) != 1 {
		t.Fatalf("a transaction's own change log must take the record: pool %d, tx %d", len(pool.changes), len(bound.changes))
	}
	if c := bound.changes[0]; c.RecordKey != "7/a" || c.PartnerID != 3 || c.CreatedBy != 9 || c.OldData["endda"] != nil || c.NewData["endda"] != "t" {
		t.Fatalf("change = %+v", c)
	}
	if err := recorder.Record(ctx, nil, "logged", model.ChangeInsert, 3, 9, []any{"7", `{"id":7}`}); err != nil || len(pool.changes) != 1 {
		t.Fatalf("without a transaction log the repository's is used: %v, %d", err, len(pool.changes))
	}
	if err := recorder.Record(ctx, nil, "unlogged", model.ChangeInsert, 3, 9, nil); err != nil || len(pool.changes) != 1 {
		t.Fatalf("an unlogged table records nothing: %v", err)
	}
	ctx = common.WithRequestID(context.WithValue(ctx, common.UserID, int64(5)), "req-1")
	typed := model.TableChangeLog{TableName: "logged", RecordKey: "8", Action: model.ChangeDelete, OldData: map[string]any{"id": 8}}
	if err := recorder.RecordChange(ctx, changeTx{bound: bound}, typed); err != nil || len(bound.changes) != 2 {
		t.Fatalf("a typed change is recorded in the transaction: %v, %d", err, len(bound.changes))
	}
	if c := bound.changes[1]; c.CreatedBy != 5 || c.RequestID != "req-1" || c.OldData["id"] != 8 {
		t.Fatalf("actor and request id default from the context: %+v", c)
	}
	typed.CreatedBy, typed.RequestID = 9, "own"
	if err := recorder.RecordChange(ctx, nil, typed); err != nil || pool.changes[1].CreatedBy != 9 || pool.changes[1].RequestID != "own" {
		t.Fatalf("an explicit actor and request id are kept: %v", err)
	}
	typed.TableName = "unlogged"
	if err := recorder.RecordChange(ctx, nil, typed); err != nil || len(pool.changes) != 2 {
		t.Fatalf("an unlogged table records nothing: %v", err)
	}
	for name, err := range map[string]error{
		"no typed log":  ChangeRecorder{DB: changeRepo{}}.RecordChange(ctx, nil, model.TableChangeLog{TableName: "logged"}),
		"no change log": ChangeRecorder{DB: changeRepo{}}.Record(ctx, nil, "logged", model.ChangeInsert, 3, 9, update),
		"wrong shape":   recorder.Record(ctx, nil, "logged", model.ChangeInsert, 3, 9, []any{"7"}),
		"bad image":     recorder.Record(ctx, nil, "logged", model.ChangeInsert, 3, 9, []any{"7", "{"}),
	} {
		if err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
