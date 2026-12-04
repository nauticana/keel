package pgsql

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/data"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
	"github.com/nauticana/keel/tablog"
)

var sqlSmoke = flag.Bool("sqlsmoke", false, "run the catalog queries on the PostgreSQL named by the libpq environment (PGHOST, PGDATABASE, ...)")

// TestForeignKeyCatalog loads the generated DDL into a scratch schema and checks
// that a foreign key to a unique key wider than the primary key pairs its columns.
func TestForeignKeyCatalog(t *testing.T) {
	if !*sqlSmoke {
		t.Skip("run with -sqlsmoke against a disposable PostgreSQL")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	scratch := fmt.Sprintf("sqlsmoke_pgsql_%d", os.Getpid())
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+scratch); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+scratch+" CASCADE"); err != nil {
			t.Errorf("drop scratch schema %s: %v", scratch, err)
		}
	}()
	if _, err := conn.Exec(ctx, "SET search_path TO "+scratch); err != nil {
		t.Fatal(err)
	}
	ddl, err := os.ReadFile("../schema/basis_pgsql.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, string(ddl)); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.Query(ctx, rewriteQueries(pgsqlMetaQueries(scratch))[data.QGetForeignKeys], scratch)
	if err != nil {
		t.Fatal(err)
	}
	var pairs []string
	for rows.Next() {
		var constraint, child, column, parent, parentColumn string
		var position int64
		if err := rows.Scan(&constraint, &child, &position, &column, &parent, &parentColumn); err != nil {
			t.Fatal(err)
		}
		if constraint == "partner_identity_provider_oidc" {
			pairs = append(pairs, fmt.Sprintf("%d:%s.%s=%s.%s", position, child, column, parent, parentColumn))
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := "[1:partner_idp_oidc.partner_id=partner_identity_provider.partner_id 2:partner_idp_oidc.provider_id=partner_identity_provider.id]"
	if fmt.Sprint(pairs) != want {
		t.Errorf("pairs = %v, want %s", pairs, want)
	}
}

// TestChangeLogStatements runs the logged insert, update and delete on a real
// PostgreSQL and checks the recorded before and after images.
func TestChangeLogStatements(t *testing.T) {
	if !*sqlSmoke {
		t.Skip("run with -sqlsmoke against a disposable PostgreSQL")
	}
	ctx := common.WithRequestID(context.Background(), "smoke-1")
	conn, err := pgx.Connect(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	scratch := fmt.Sprintf("sqlsmoke_changelog_%d", os.Getpid())
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+scratch); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+scratch+" CASCADE"); err != nil {
			t.Errorf("drop scratch schema %s: %v", scratch, err)
		}
	}()
	ddl, err := os.ReadFile("../schema/basis_pgsql.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "SET search_path TO "+scratch+"; "+string(ddl)); err != nil {
		t.Fatal(err)
	}
	table := loggedTable()
	table.Columns = table.Columns[:2]
	logger := &tablog.TableLoggerPgsql{Client: conn, Schema: scratch}
	s := &TableServicePgsql{Table: table, AuthQuery: &stubAuthQuery{permRows: wildcardSelectGrant()}, Client: conn, Schema: scratch, Changes: logger}
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertSingle(ctx, 0, 0, map[string]any{"id": "SMOKE", "caption": "before"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, 0, 0, map[string]any{"id": "SMOKE", "caption": "after"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, 0, 0, map[string]any{"id": "SMOKE"}); err != nil {
		t.Fatal(err)
	}
	s.Changes = &fakeTableLogger{err: errors.New("logger unavailable")}
	if _, err := s.InsertSingle(ctx, 0, 0, map[string]any{"id": "ROLLBACK", "caption": "must not persist"}); err == nil {
		t.Fatal("write succeeded when change logging failed")
	}
	var count int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM authorization_role WHERE id = 'ROLLBACK'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed logged write left %d rows: %v", count, err)
	}
	s.Changes = logger
	rows, err := conn.Query(ctx, `SELECT action || ':' || COALESCE(old_data::jsonb ->> 'caption', '-') || ':' || COALESCE(new_data::jsonb ->> 'caption', '-') || ':' || request_id
  FROM table_change_log WHERE table_name = 'authorization_role' AND record_key = 'SMOKE' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if want := "[I:-:before:smoke-1 U:before:after:smoke-1 D:after:-:smoke-1]"; fmt.Sprint(got) != want {
		t.Errorf("change log = %v, want %s", got, want)
	}
	change := &model.TableChangeLog{TableName: "authorization_role", Action: model.ChangeAction, ActionName: "RELOAD", NewData: map[string]any{"k": "v"}, RequestID: "smoke-1"}
	if err := logger.LogChange(ctx, change); err != nil || change.ID == 0 {
		t.Fatalf("log action: id %d, %v", change.ID, err)
	}
	read, err := logger.GetChange(ctx, change.ID, 0, 0)
	if err != nil || read.ActionName != "RELOAD" || read.RequestID != "smoke-1" || read.NewData["k"] != "v" || read.OldData != nil {
		t.Fatalf("read back %+v, %v", read, err)
	}
	for _, scope := range [][2]int64{{5, 0}, {0, 9}} {
		if _, err := logger.GetChange(ctx, change.ID, scope[0], int(scope[1])); !errors.Is(err, port.ErrChangeNotFound) {
			t.Errorf("scope %v: %v, want ErrChangeNotFound", scope, err)
		}
	}
}
