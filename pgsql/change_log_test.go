package pgsql

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
	"github.com/nauticana/keel/tablog"
)

// loggedTable is a change-logged table with a secret column.
func loggedTable() *model.TableDefinition {
	idCol := &model.TableColumn{ColumnName: "id", PascalName: "Id", IsKey: true}
	return &model.TableDefinition{
		TableName: "authorization_role",
		Columns: []*model.TableColumn{
			idCol,
			{ColumnName: "caption", PascalName: "Caption", DataType: model.DT_STRING},
			{ColumnName: "token_hash", PascalName: "TokenHash", DataType: model.DT_STRING, DisplayMode: model.DisplaySecret},
		},
		Keys:       []*model.TableColumn{idCol},
		LogChanges: true,
	}
}

// changedQuerier answers every Query with rows, as the changed-rows statement returns them.
type changedQuerier struct {
	sql  string
	rows [][]any
}

func (q *changedQuerier) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	q.sql = sql
	return pgconn.CommandTag{}, nil
}
func (q *changedQuerier) Query(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
	q.sql = sql
	return &fakeRows{rows: q.rows}, nil
}
func (q *changedQuerier) QueryRow(context.Context, string, ...any) pgx.Row { return nil }

// fakeTableLogger records every change; err fails them.
type fakeTableLogger struct {
	port.TableLogger
	changes []*model.TableChangeLog
	err     error
}

func (f *fakeTableLogger) LogChange(_ context.Context, change *model.TableChangeLog) error {
	f.changes = append(f.changes, change)
	return f.err
}

func loggedService(t *testing.T, rows ...[]any) (*TableServicePgsql, *changedQuerier, *fakeTableLogger) {
	t.Helper()
	s, _ := newService(t, loggedTable(), &stubAuthQuery{permRows: wildcardSelectGrant()})
	q, logger := &changedQuerier{rows: rows}, &fakeTableLogger{}
	s.Client, s.Changes = q, logger
	return s, q, logger
}

func TestLoggedWriteReturnsImagesToTheLogger(t *testing.T) {
	ctx := context.Background()
	s, q, logger := loggedService(t, []any{int64(-1), "R", `{"id":"R","caption":"before"}`, `{"id":"R","caption":"after"}`, nil})
	if err := s.Update(ctx, 0, 7, map[string]any{"id": "R", "caption": "after"}); err != nil {
		t.Fatal(err)
	}
	want := `WITH changed AS (UPDATE "public"."authorization_role" SET "caption" = $1 WHERE "id" = $2 RETURNING *) SELECT -1, concat_ws('/', c."id"), ` +
		`(to_jsonb(o) - ARRAY['token_hash'])::text, (to_jsonb(c) - ARRAY['token_hash'])::text, NULL FROM changed c LEFT JOIN "public"."authorization_role" o ON o."id" = c."id"`
	if q.sql != want {
		t.Fatalf("sql\n got %s\nwant %s", q.sql, want)
	}
	if len(logger.changes) != 1 {
		t.Fatalf("logged %d changes, want 1", len(logger.changes))
	}
	c := logger.changes[0]
	if c.TableName != "authorization_role" || c.RecordKey != "R" || c.Action != model.ChangeUpdate || c.CreatedBy != 7 ||
		c.OldData["caption"] != "before" || c.NewData["caption"] != "after" {
		t.Errorf("change = %+v", c)
	}
}

func TestLoggedDeleteSwapsImages(t *testing.T) {
	s, q, logger := loggedService(t, []any{int64(-1), "R", nil, `{"id":"R"}`, nil})
	if err := s.Delete(context.Background(), 0, 7, map[string]any{"id": "R"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(q.sql, `concat_ws('/', c."id"), (to_jsonb(c) - ARRAY['token_hash'])::text, NULL, NULL FROM changed c`) {
		t.Errorf("sql %s", q.sql)
	}
	if len(logger.changes) != 1 || logger.changes[0].Action != model.ChangeDelete {
		t.Errorf("changes %+v", logger.changes)
	}
}

func TestLoggedWriteFailsWhenTheRecordFails(t *testing.T) {
	s, _, logger := loggedService(t, []any{int64(-1), "R", nil, `{"id":"R"}`, nil})
	logger.err = errors.New("disk full")
	if err := s.Delete(context.Background(), 0, 7, map[string]any{"id": "R"}); !errors.Is(err, logger.err) {
		t.Fatalf("err = %v, want the logger's", err)
	}
	s.Changes = nil
	if err := s.Delete(context.Background(), 0, 7, map[string]any{"id": "R"}); err == nil || !strings.Contains(err.Error(), "no change log") {
		t.Fatalf("no logger: %v", err)
	}
}

func TestUnloggedTableWritesPlainStatement(t *testing.T) {
	table := loggedTable()
	table.LogChanges = false
	s, qc := newService(t, table, &stubAuthQuery{permRows: wildcardSelectGrant()})
	_ = s.Delete(context.Background(), 0, 7, map[string]any{"id": "R"})
	if want := `DELETE FROM "public"."authorization_role" WHERE "id" = $1`; qc.sql != want || len(qc.args) != 1 {
		t.Errorf("sql %s args %v, want %s", qc.sql, qc.args, want)
	}
}

func TestWithTxRebindsTheDatabaseLogger(t *testing.T) {
	s, _ := newService(t, loggedTable(), &stubAuthQuery{permRows: wildcardSelectGrant()})
	s.Changes = &tablog.TableLoggerPgsql{Client: &changedQuerier{}, Schema: "public"}
	var tx pgx.Tx
	bound := s.WithTx(tx).Changes.(*tablog.TableLoggerPgsql)
	if bound == s.Changes || bound.Client != tx || bound.Schema != "public" {
		t.Errorf("tx-bound logger %+v", bound)
	}
}

func TestChangeLogRefusesGenericWrites(t *testing.T) {
	idCol := &model.TableColumn{ColumnName: "id", PascalName: "Id", IsKey: true}
	table := &model.TableDefinition{TableName: model.ChangeLogTable, Keys: []*model.TableColumn{idCol},
		Columns: []*model.TableColumn{idCol, {ColumnName: "action", PascalName: "Action"}}}
	s, qc := newService(t, table, &stubAuthQuery{permRows: wildcardSelectGrant()})
	ctx := context.Background()
	_, insertErr := s.Insert(ctx, 0, 7, map[string]any{"id": int64(1)})
	for name, err := range map[string]error{
		"insert": insertErr,
		"update": s.Update(ctx, 0, 7, map[string]any{"id": int64(1), "action": "U"}),
		"patch":  s.Patch(ctx, 0, 7, map[string]any{"id": int64(1)}, map[string]any{"action": "U"}),
		"delete": s.Delete(ctx, 0, 7, map[string]any{"id": int64(1)}),
	} {
		if appErr, ok := errors.AsType[*model.AppError](err); !ok || appErr.Code != "FORBIDDEN" || qc.sql != "" {
			t.Errorf("%s: err %v, sql %q; want refusal without a statement", name, err, qc.sql)
		}
	}
}
