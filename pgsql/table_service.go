package pgsql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/data"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
	"github.com/nauticana/keel/tablog"
)

// scopePartnerFilter pins a PartnerSpecific query to the caller's partner: a
// foreign partner_id is coerced to the caller's scope (to 0 — no rows — for a
// user with no partner) unless the caller holds a global role or is a trusted
// system caller (no user AND no partner scope). So API-key callers (userID==0,
// partnerID>0) can't read another tenant via ?partner_id, and a user with no
// partner (e.g. a cross-partner rider) can't read a partner through generic
// CRUD — that access belongs in a custom owner-scoped (user_id) handler.
func scopePartnerFilter(where map[string]any, partnerID int64, userID int, globalRole bool) {
	supplied, set := where["partner_id"]
	switch {
	case !set:
		where["partner_id"] = partnerID
	case globalRole:
		// cross-partner role: honor the supplied partner_id.
	case userID <= 0 && partnerID <= 0:
		// trusted system caller with no scope (worker/job): honor the filter.
	case common.AsInt64(supplied) != partnerID:
		where["partner_id"] = partnerID
	}
}

// pgxQuerier is the pgx surface a pool and a transaction share, so table and
// query services run the same code on either.
type pgxQuerier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

var (
	_ pgxQuerier = (*pgxpool.Pool)(nil)
	_ pgxQuerier = (pgx.Tx)(nil)
)

type TableServicePgsql struct {
	data.AbstractTableService
	// Client is a pgxQuerier — usually a *pgxpool.Pool, but inside a
	// RunInTx callback Client is a pgx.Tx so the same struct can drive
	// either pooled or transactional writes. Keep this as an
	// interface, not a concrete type — the interface widening was
	// the whole point of the v0.4.2 P1-35 refactor.
	Client pgxQuerier
	Schema string
	// Changes records writes to a log_changes table.
	Changes       port.TableLogger
	sqlSelectAll  string
	sqlWhereByID  string
	sqlSelectByID string
	sqlUpdateByID string
	sqlDeleteByID string
}

// WithTx returns a shallow copy of the receiver with Client replaced
// by tx. All cached SQL strings, schema metadata, and abstract-base
// state are shared — only the connection underneath is different.
// The returned value is only safe to use for the lifetime of tx.
func (s *TableServicePgsql) WithTx(tx pgx.Tx) *TableServicePgsql {
	cp := *s
	cp.Client = tx
	if logger, ok := s.Changes.(*tablog.TableLoggerPgsql); ok {
		cp.Changes = logger.WithTx(tx)
	}
	return &cp
}

func (s *TableServicePgsql) Placeholder(idx int) string {
	return fmt.Sprintf("$%d", idx)
}

// quoteIdent wraps a SQL identifier in double-quotes and escapes any
// embedded `"` so reserved-word column / table names (`user`, `order`,
// `desc`, etc.) round-trip cleanly. PostgreSQL preserves case for
// quoted identifiers — keel schema YAMLs use lowercase, so the
// quoting is purely defensive against keyword collisions and not a
// case-sensitivity change. (P1-44.)
func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// quotedTable returns the schema-qualified, double-quoted form of
// the bound table — used in every SQL string built by this service.
func (s *TableServicePgsql) quotedTable() string {
	return quoteIdent(s.Schema) + "." + quoteIdent(s.Table.TableName)
}

// resolveColumnName accepts either the snake_case ColumnName or the
// PascalName form a JSON client would use, and returns the canonical
// column name when it appears in the table's column list. Returns
// "", false for keys not in the table — Get/Delete treat that as a
// SQL-injection attempt and refuse the request.
//
// Without this guard, the WHERE-builder in Get/Delete would inline
// any caller-supplied map key directly into the SQL string. A
// downstream HTTP handler that mapped query-string parameters into
// the where map without filtering would become an arbitrary-SQL
// vector. Centralizing the check at the data layer means every
// caller is protected, even the careless ones.
func (s *TableServicePgsql) resolveColumnName(key string) (string, bool) {
	if key == "" {
		return "", false
	}
	for _, col := range s.Table.Columns {
		if col.ColumnName == key || col.PascalName == key {
			return col.ColumnName, true
		}
	}
	return "", false
}

// skipInsertCol reports whether a column is omitted from generated INSERTs.
// Explicit display modes win over the legacy timestamp-default heuristic, so a
// D/I column with a defaulted timestamp is still written. Sequence handling is
// separate (the caller checks SequenceName after this).
func skipInsertCol(col *model.TableColumn) bool {
	switch col.DisplayMode {
	case model.DisplayHidden, model.DisplayReadonly, model.DisplayUpdateStamp, model.DisplaySecret:
		return true // system-managed: DB default / trigger fills it (U stamps on UPDATE only; S owned by dedicated flows)
	case "":
		return col.HasDefault && col.DataType == model.DT_TIME // unmoded audit timestamps
	}
	return false
}

// skipUpdateCol reports whether a column is omitted from generated UPDATE SETs
// (beyond keys and the UserSpecific user_id pin, handled separately).
// updateStampKind classifies a 'U' audit-stamp column by its target value on
// UPDATE: stampNow → set now() inline (timestamp), stampUser → bind the
// updater's user_id (integer). stampNone = not a usable stamp (non-U, or an
// unsupported type) and is treated as not-updatable, like 'R'.
const (
	stampNone = iota
	stampNow
	stampUser
)

func updateStampKind(col *model.TableColumn) int {
	if col.DisplayMode != model.DisplayUpdateStamp {
		return stampNone
	}
	switch col.DataType {
	case model.DT_TIME:
		return stampNow
	case model.DT_INT, model.DT_BIGINT:
		return stampUser
	}
	return stampNone
}

func skipUpdateCol(col *model.TableColumn) bool {
	switch col.DisplayMode {
	case model.DisplayHidden, model.DisplayReadonly, model.DisplayInsertOnly, model.DisplaySecret:
		return true
	case model.DisplayUpdateStamp:
		return updateStampKind(col) == stampNone // unsupported type → not updatable
	}
	return false
}

func (s *TableServicePgsql) Init() error {
	if len(s.Table.Keys) < 1 || len(s.Table.Columns) < 1 {
		return fmt.Errorf("columns or ID fields not defined for table %s.%s", s.Schema, s.Table.TableName)
	}
	var cols []string
	for _, col := range s.Table.Columns {
		cols = append(cols, quoteIdent(col.ColumnName))
	}
	s.sqlSelectAll = fmt.Sprintf("SELECT %s FROM %s", strings.Join(cols, ", "), s.quotedTable())
	idPlaceholders := make([]string, len(s.Table.Keys))
	for i, id := range s.Table.Keys {
		idPlaceholders[i] = fmt.Sprintf("%s = %s", quoteIdent(id.ColumnName), s.Placeholder(i+1))
	}
	s.sqlWhereByID = " WHERE " + strings.Join(idPlaceholders, " AND ")
	s.sqlSelectByID = s.sqlSelectAll + s.sqlWhereByID
	s.sqlDeleteByID = "DELETE FROM " + s.quotedTable() + s.sqlWhereByID

	var updateSet []string
	plcCnt := 1
	for _, col := range s.Table.Columns {
		isId := false
		for _, id := range s.Table.Keys {
			if col.ColumnName == id.ColumnName {
				isId = true
				break
			}
		}
		if isId {
			continue
		}
		// user_id / partner_id are immutable scope columns — excluded from the
		// UPDATE SET so ownership/tenancy can't be reassigned via CRUD. Update()
		// depends on these exclusions: its value loop applies the same skips.
		if s.Table.UserSpecific && col.ColumnName == "user_id" {
			continue
		}
		if s.Table.PartnerSpecific && col.ColumnName == "partner_id" {
			continue
		}
		// R/H/I columns are not user-updatable (must stay in sync with the
		// Update() value-binding loop below).
		if skipUpdateCol(col) {
			continue
		}
		// 'U' audit stamp: keel sets the value, not the caller — now() inline
		// for timestamps, a bound user_id placeholder for integers.
		switch updateStampKind(col) {
		case stampNow:
			updateSet = append(updateSet, fmt.Sprintf("%s = now()", quoteIdent(col.ColumnName)))
			continue
		case stampUser:
			updateSet = append(updateSet, fmt.Sprintf("%s = %s", quoteIdent(col.ColumnName), s.Placeholder(plcCnt)))
			plcCnt++
			continue
		}
		updateSet = append(updateSet, fmt.Sprintf("%s = %s", quoteIdent(col.ColumnName), s.Placeholder(plcCnt)))
		plcCnt++
	}
	if len(updateSet) == 0 {
		s.sqlUpdateByID = ""
	} else {
		updateWherePlc := make([]string, len(s.Table.Keys))
		for i := range s.Table.Keys {
			updateWherePlc[i] = fmt.Sprintf("%s = %s", quoteIdent(s.Table.Keys[i].ColumnName), s.Placeholder(plcCnt))
			plcCnt++
		}
		s.sqlUpdateByID = "UPDATE " + s.quotedTable() + " SET " + strings.Join(updateSet, ", ") + " WHERE " + strings.Join(updateWherePlc, " AND ")
	}
	// INSERT SQL is built per row in InsertSingle so a cleared value on a
	// column with a DB default can emit DEFAULT instead of binding NULL.
	return nil
}

// quoteSQLString wraps a string for embedding as a SQL literal in
// places where a placeholder isn't accepted (e.g. `nextval('...')`).
// Doubles single-quotes per RFC and rejects backslashes (which
// PostgreSQL treats specially when standard_conforming_strings is
// off). Sequence names produced by the schema YAML pipeline are
// already restricted to ASCII identifiers, so this is a defensive
// belt-and-suspenders check.
func quoteSQLString(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// selectPlan is the resolved shape of one scoped read: the SELECT statement,
// the WHERE fragment a COUNT over the same rows reuses, the bound values, and
// whether the primary-key fast path matched (at most one row).
type selectPlan struct {
	text  string
	where string
	vals  []any
	byKey bool
}

// planSelect authorizes the read, pins the caller's partner / owner scope, and
// builds the statement. Get and GetPage both go through it so no scoping rule
// can apply to one path and not the other.
func (s *TableServicePgsql) planSelect(ctx context.Context, partnerID int64, userID int, where map[string]any) (*selectPlan, error) {
	allowed, ownScope := false, false
	if userID > 0 {
		allowed, ownScope = s.CheckPermission(ctx, model.UserPrincipal(userID), "SELECT")
		if !allowed {
			return nil, noAuthorization("SELECT", s.Table.TableName)
		}
	}
	plan := &selectPlan{}
	var sqlText string
	var vals []any

	// PartnerUserScoped is the user_account-style flag: rows are global
	// (no partner_id column) and access must be JOIN-filtered through
	// partner_user. Compute the gate once here so both the by-key fast
	// path and the generic WHERE-builder branch reuse the same answer.
	// Bypass for global-trust roles (SUPER / BUSINESS_ADMIN / etc.) —
	// IsGlobalRole fails closed, so a query failure during the role
	// check applies the stricter scope rather than skipping it.
	applyPartnerUserScope := s.Table.PartnerUserScoped && userID > 0 && !s.IsGlobalRole(ctx, userID)

	if s.Table.PartnerSpecific {
		if where == nil {
			where = make(map[string]any)
		}
		scopePartnerFilter(where, partnerID, userID, s.IsGlobalRole(ctx, userID))
	}
	// Apply user_id filter only when the caller's permission is broad
	// (wildcard match). An explicit per-table grant — typical of admin
	// roles like FINANCE_ADMIN — leaves ownScope=false and lets the
	// admin read across all owners.
	if s.Table.UserSpecific && userID > 0 && ownScope {
		if where == nil {
			where = make(map[string]any)
		}
		// Owner-lock: force `user_id = caller` so a caller-supplied
		// ?user_id=<victim> cannot preserve a foreign scope. Force, not
		// fall back — a wildcard-grant caller only ever reads its own rows,
		// and the cascade's propagated user_id already equals the session's.
		where["user_id"] = userID
	}
	if len(where) == len(s.Table.Keys) && len(where) > 0 {
		match := true
		sortedVals := make([]any, len(s.Table.Keys))
		for i, col := range s.Table.Keys {
			if val, ok := where[col.ColumnName]; ok {
				sortedVals[i] = val
			} else {
				match = false
				break
			}
		}
		if match {
			plan.byKey = true
			plan.where = s.sqlWhereByID
			vals = sortedVals
			// By-key fast path on a PartnerUserScoped table still needs
			// the partner_user gate — a PARTNER_ADMIN supplying a known
			// user_id from another partner would otherwise round-trip the
			// row. Append the subquery and the session's partner as the
			// next positional placeholder. The primary key on
			// user_account is single-column (`id`), so the join condition
			// targets the first (and only) key.
			if applyPartnerUserScope {
				keyCol := s.Table.Keys[0].ColumnName
				plan.where += fmt.Sprintf(" AND %s IN (SELECT user_id FROM %s WHERE partner_id = %s)",
					quoteIdent(keyCol), quoteIdent("partner_user"), s.Placeholder(len(vals)+1))
				vals = append(vals, partnerID)
			}
			sqlText = s.sqlSelectAll + plan.where
		}
	}
	if sqlText == "" {
		sqlText = s.sqlSelectAll
		var conditions []string
		plcCnt := 1
		for k, v := range where {
			colName, ok := s.resolveColumnName(k)
			if !ok {
				return nil, model.NewBadRequest(fmt.Sprintf("invalid filter column: %s", k))
			}
			conditions = append(conditions, fmt.Sprintf("%s = %s", quoteIdent(colName), s.Placeholder(plcCnt)))
			vals = append(vals, v)
			plcCnt++
		}
		// Generic-WHERE branch: same partner_user gate as the by-key
		// fast path, expressed as an additional condition. Joins the
		// subquery on the table's primary key (id).
		if applyPartnerUserScope {
			keyCol := s.Table.Keys[0].ColumnName
			conditions = append(conditions, fmt.Sprintf("%s IN (SELECT user_id FROM %s WHERE partner_id = %s)",
				quoteIdent(keyCol), quoteIdent("partner_user"), s.Placeholder(plcCnt)))
			vals = append(vals, partnerID)
		}
		if len(conditions) > 0 {
			plan.where = " WHERE " + strings.Join(conditions, " AND ")
		}
		sqlText += plan.where
	}
	plan.text = sqlText
	plan.vals = vals
	return plan, nil
}

// orderTerm is one validated ORDER BY element: a canonical column name and an
// optional direction keyword.
type orderTerm struct {
	column    string
	direction string
}

func (t orderTerm) sql() string {
	if t.direction == "" {
		return quoteIdent(t.column)
	}
	return quoteIdent(t.column) + " " + t.direction
}

func orderSQL(terms []orderTerm) string {
	if len(terms) == 0 {
		return ""
	}
	parts := make([]string, len(terms))
	for i, term := range terms {
		parts[i] = term.sql()
	}
	return " ORDER BY " + strings.Join(parts, ", ")
}

// orderTerms validates a caller-supplied ordering against the table's declared
// columns. Terms are comma-separated, each a column with an optional ASC / DESC
// ("name DESC, created_at"). Anything that doesn't resolve to a column is
// rejected — never dropped — so a typo can't silently reorder a paged read.
func (s *TableServicePgsql) orderTerms(orderby string) ([]orderTerm, error) {
	if strings.TrimSpace(orderby) == "" {
		return nil, nil
	}
	var terms []orderTerm
	for raw := range strings.SplitSeq(orderby, ",") {
		fields := strings.Fields(raw)
		if len(fields) == 0 {
			continue
		}
		if len(fields) > 2 {
			return nil, model.NewBadRequest(fmt.Sprintf("invalid order by term: %s", strings.TrimSpace(raw)))
		}
		colName, ok := s.resolveOrderColumn(fields[0])
		if !ok {
			return nil, model.NewBadRequest(fmt.Sprintf("invalid order by column: %s", fields[0]))
		}
		term := orderTerm{column: colName}
		if len(fields) == 2 {
			switch upper := strings.ToUpper(fields[1]); upper {
			case "ASC", "DESC":
				term.direction = upper
			default:
				return nil, model.NewBadRequest(fmt.Sprintf("invalid order by direction: %s", fields[1]))
			}
		}
		terms = append(terms, term)
	}
	return terms, nil
}

// resolveOrderColumn matches either name form, case-insensitively, so clients
// can order by the snake_case column or the PascalName they read in the JSON.
func (s *TableServicePgsql) resolveOrderColumn(key string) (string, bool) {
	lower := strings.ToLower(key)
	for _, col := range s.Table.Columns {
		if strings.ToLower(col.ColumnName) == lower || strings.ToLower(col.PascalName) == lower {
			return col.ColumnName, true
		}
	}
	return "", false
}

// stableOrder appends any primary-key column the caller didn't already name, so
// the ordering is total. Without it, rows that tie under the caller's ORDER BY
// come back in whatever order the plan produces, and a client walking offsets
// can see the same row twice or miss one entirely.
func (s *TableServicePgsql) stableOrder(terms []orderTerm) []orderTerm {
	named := make(map[string]bool, len(terms))
	for _, term := range terms {
		named[term.column] = true
	}
	for _, key := range s.Table.Keys {
		if !named[key.ColumnName] {
			terms = append(terms, orderTerm{column: key.ColumnName})
		}
	}
	return terms
}

func (s *TableServicePgsql) Get(ctx context.Context, partnerID int64, userID int, where map[string]any, orderby string) ([]any, error) {
	plan, err := s.planSelect(ctx, partnerID, userID, where)
	if err != nil {
		return nil, err
	}
	terms, err := s.orderTerms(orderby)
	if err != nil {
		return nil, err
	}
	return s.selectRows(ctx, plan.text+orderSQL(terms), plan.vals...)
}

// GetPage pushes the page bounds into SQL and reports the unpaged total, so a
// bounded response costs a bounded read instead of a full-table scan.
func (s *TableServicePgsql) GetPage(ctx context.Context, partnerID int64, userID int, where map[string]any, page model.PageRequest) ([]any, int, error) {
	plan, err := s.planSelect(ctx, partnerID, userID, where)
	if err != nil {
		return nil, 0, err
	}
	terms, err := s.orderTerms(page.OrderBy)
	if err != nil {
		return nil, 0, err
	}
	// The primary-key fast path returns at most one row; LIMIT / OFFSET and a
	// COUNT would only add work.
	if plan.byKey {
		items, err := s.selectRows(ctx, plan.text+orderSQL(terms), plan.vals...)
		if err != nil {
			return nil, 0, err
		}
		return page.Slice(items), len(items), nil
	}
	offset := max(page.Offset, 0)
	sqlText := plan.text + orderSQL(s.stableOrder(terms))
	vals := append([]any(nil), plan.vals...)
	if page.Limit > 0 {
		sqlText += " LIMIT " + s.Placeholder(len(vals)+1)
		vals = append(vals, page.Limit)
	}
	if offset > 0 {
		sqlText += " OFFSET " + s.Placeholder(len(vals)+1)
		vals = append(vals, offset)
	}
	items, err := s.selectRows(ctx, sqlText, vals...)
	if err != nil {
		return nil, 0, err
	}
	// A first page that didn't fill is the entire result set — the COUNT would
	// tell us what we already know.
	if offset == 0 && (page.Limit <= 0 || len(items) < page.Limit) {
		return items, len(items), nil
	}
	total, err := s.countRows(ctx, plan)
	if err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

// countRows counts the rows the plan selects, reusing its WHERE fragment and
// bound values so the total always describes the same scoped set as the page.
func (s *TableServicePgsql) countRows(ctx context.Context, plan *selectPlan) (int, error) {
	var total int64
	sqlText := "SELECT count(*) FROM " + s.quotedTable() + plan.where
	if err := s.Client.QueryRow(ctx, sqlText, plan.vals...).Scan(&total); err != nil {
		return 0, fmt.Errorf("failed to count rows: %w", err)
	}
	return int(total), nil
}

func (s *TableServicePgsql) selectRows(ctx context.Context, sqlText string, vals ...any) ([]any, error) {
	rows, err := s.Client.Query(ctx, sqlText, vals...)
	if err != nil {
		return nil, fmt.Errorf("failed to run query: %w", err)
	}
	defer rows.Close()

	var results []any
	for rows.Next() {
		row, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		rowMap := make(map[string]any, len(row)+1)
		for i, v := range row {
			rowMap[s.Table.Columns[i].PascalName] = v
		}
		rowMap["op_code"] = "R"
		results = append(results, rowMap)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read rows: %w", err)
	}
	return results, nil
}

func (s *TableServicePgsql) InsertSingle(ctx context.Context, partnerID int64, userID int, item any) (int64, error) {
	var cols, vals []string
	var args []any
	hasSequence := false
	seqColumn := ""
	generatedKey := s.Table.UnsequencedSurrogateKey()
	generatedID := int64(-1)
	plc := 1
	for _, col := range s.Table.Columns {
		// R/H (and unmoded audit timestamps) are server-managed.
		if skipInsertCol(col) {
			continue
		}
		cols = append(cols, quoteIdent(col.ColumnName))
		if col.SequenceName != "" {
			hasSequence = true
			seqColumn = col.ColumnName
			vals = append(vals, fmt.Sprintf("nextval(%s)", quoteSQLString(col.SequenceName)))
			continue
		}
		var v any
		switch {
		case s.Table.PartnerSpecific && col.ColumnName == "partner_id":
			v = partnerID
		case s.Table.UserSpecific && col.ColumnName == "user_id" && userID > 0:
			// Force user_id = authenticated user. Ignore whatever the
			// caller supplied so a row owner can never be spoofed at
			// insert time. userID==0 (system / anonymous) keeps the
			// caller-supplied value as a safety hatch for backfills.
			v = userID
		default:
			var err error
			if v, err = s.ExtractValue(item, col); err != nil {
				return -1, err
			}
		}
		if col == generatedKey && !isPositiveID(v) {
			if s.IdGenerator == nil {
				return -1, fmt.Errorf("table %s: key %s has no sequence and no id generator is wired", s.Table.TableName, col.ColumnName)
			}
			generatedID = s.IdGenerator.NextID()
			v = generatedID
		}
		// A cleared/missing value (nil) on a column that has a DB default emits
		// the SQL DEFAULT keyword so the default applies (e.g. NOT NULL ...
		// DEFAULT 0) rather than binding NULL and tripping the constraint.
		if v == nil && col.HasDefault {
			vals = append(vals, "DEFAULT")
			continue
		}
		vals = append(vals, s.Placeholder(plc))
		plc++
		args = append(args, v)
	}
	returning := ""
	if hasSequence {
		returning = quoteIdent(seqColumn)
	}
	id, err := s.write(ctx, "INSERT INTO "+s.quotedTable()+" ("+strings.Join(cols, ", ")+") VALUES ("+strings.Join(vals, ", ")+")",
		model.ChangeInsert, returning, args, userID)
	if hasSequence {
		if err != nil {
			return -1, fmt.Errorf("failed to insert record: %w", err)
		}
		return id, nil
	}
	if err != nil {
		return -1, err
	}
	return generatedID, nil
}

// isPositiveID reports whether a caller-supplied key value is a usable id.
func isPositiveID(v any) bool {
	id, ok := common.AsInt64OK(v)
	return ok && id > 0
}

// Insert writes one row (when item is a scalar) or many (when item is
// a slice) and returns the sequence-assigned ids. Tables without a
// sequence return an empty slice rather than `[-1]` (P1-43) so
// callers can distinguish "row inserted, no id" from "row inserted
// with an int64 id".
func (s *TableServicePgsql) Insert(ctx context.Context, partnerID int64, userID int, item any) ([]int64, error) {
	if err := s.authorizeWrite(ctx, userID, "INSERT"); err != nil {
		return nil, err
	}
	val := reflect.ValueOf(item)
	// UserSpecific writes are STRICT: the user_id column is force-set
	// to the authenticated caller regardless of the caller's scope (an
	// admin's explicit grant doesn't bypass the owner-pin). Admins
	// that need to seed rows on behalf of another user must use a
	// custom service-layer handler that writes raw SQL — generic CRUD
	// on UserSpecific tables is owner-locked to prevent spoofing.
	// userID == 0 (system / backfill) keeps InsertSingle's
	// `userID > 0` guard inactive so the caller-supplied value is
	// used — that's the safety hatch for one-off migrations.
	if val.Kind() != reflect.Slice {
		id, err := s.InsertSingle(ctx, partnerID, userID, item)
		if err != nil {
			return nil, err
		}
		if id < 0 {
			// No sequence on this table — return an empty slice so
			// callers don't propagate the -1 sentinel into row writes.
			return nil, nil
		}
		return []int64{id}, nil
	}
	if val.Len() == 0 {
		return nil, nil
	}
	var results []int64
	for i := 0; i < val.Len(); i++ {
		id, err := s.InsertSingle(ctx, partnerID, userID, val.Index(i).Interface())
		if err != nil {
			return nil, err
		}
		if id >= 0 {
			results = append(results, id)
		}
	}
	return results, nil
}

func (s *TableServicePgsql) Update(ctx context.Context, partnerID int64, userID int, item any) error {
	if err := s.authorizeWrite(ctx, userID, "UPDATE"); err != nil {
		return err
	}
	if s.sqlUpdateByID == "" {
		return nil // no updatable columns
	}
	// Tenant/owner scoping mirrors Get/Delete: append partner_id / user_id
	// predicates so a caller who knows a foreign PK gets ROW_COUNT=0. Global
	// roles and trusted system callers (no user, no partner) bypass.
	globalRole := s.IsGlobalRole(ctx, userID)
	applyPartner := s.Table.PartnerSpecific && !(userID <= 0 && partnerID <= 0) && !globalRole
	applyPartnerUserScope := s.Table.PartnerUserScoped && userID > 0 && !globalRole
	useUserGuard := s.Table.UserSpecific && userID > 0
	vals := make([]any, 0, len(s.Table.Columns))
	for _, col := range s.Table.Columns {
		isId := false
		for _, id := range s.Table.Keys {
			if col.ColumnName == id.ColumnName {
				isId = true
				break
			}
		}
		if isId {
			continue
		}
		// Init excluded the immutable scope columns (user_id / partner_id)
		// from the SET; skip them here too so the value list and the
		// placeholder list stay in sync.
		if s.Table.UserSpecific && col.ColumnName == "user_id" {
			continue
		}
		if s.Table.PartnerSpecific && col.ColumnName == "partner_id" {
			continue
		}
		if skipUpdateCol(col) {
			continue
		}
		// Mirror the SET-clause stamp handling: now() consumes no arg, a
		// user_id stamp binds the authenticated updater.
		switch updateStampKind(col) {
		case stampNow:
			continue
		case stampUser:
			vals = append(vals, userID)
			continue
		}
		v, err := s.ExtractValue(item, col)
		if err != nil {
			return err
		}
		vals = append(vals, v)
	}
	for _, id := range s.Table.Keys {
		v, err := s.ExtractValue(item, id)
		if err != nil {
			return err
		}
		vals = append(vals, v)
	}
	sqlText := s.sqlUpdateByID
	if applyPartner {
		sqlText += " AND " + quoteIdent("partner_id") + " = " + s.Placeholder(len(vals)+1)
		vals = append(vals, partnerID)
	}
	if applyPartnerUserScope {
		keyCol := s.Table.Keys[0].ColumnName
		sqlText += fmt.Sprintf(" AND %s IN (SELECT user_id FROM %s WHERE partner_id = %s)",
			quoteIdent(keyCol), quoteIdent("partner_user"), s.Placeholder(len(vals)+1))
		vals = append(vals, partnerID)
	}
	if useUserGuard {
		sqlText += " AND " + quoteIdent("user_id") + " = " + s.Placeholder(len(vals)+1)
		vals = append(vals, userID)
	}
	_, err := s.write(ctx, sqlText+s.openRowGuard(), model.ChangeUpdate, "", vals, userID)
	return err
}

// openRowGuard keeps generic writes off rows whose endda is set.
func (s *TableServicePgsql) openRowGuard() string {
	if !s.Table.EndedReadOnly {
		return ""
	}
	return " AND " + quoteIdent("endda") + " IS NULL"
}

func (s *TableServicePgsql) Patch(ctx context.Context, partnerID int64, userID int, key map[string]any, changes map[string]any) error {
	if err := s.authorizeWrite(ctx, userID, "UPDATE"); err != nil {
		return err
	}
	globalRole := s.IsGlobalRole(ctx, userID)
	applyPartner := s.Table.PartnerSpecific && !(userID <= 0 && partnerID <= 0) && !globalRole
	applyPartnerUserScope := s.Table.PartnerUserScoped && userID > 0 && !globalRole
	useUserGuard := s.Table.UserSpecific && userID > 0
	var set []string
	vals := make([]any, 0, len(changes)+len(s.Table.Keys)+2)
	named := 0
	for _, col := range s.Table.Columns {
		if s.isKeyColumn(col.ColumnName) {
			continue
		}
		listed := hasColumn(changes, col)
		if listed {
			named++
		}
		// Same rules as Update: scope columns and R/H/I/S never move; U stamps
		// are keel-set on every write whether or not the caller listed them.
		if (s.Table.UserSpecific && col.ColumnName == "user_id") || (s.Table.PartnerSpecific && col.ColumnName == "partner_id") || skipUpdateCol(col) {
			if listed {
				return fmt.Errorf("column %s.%s is not updatable", s.Table.TableName, col.ColumnName)
			}
			continue
		}
		switch updateStampKind(col) {
		case stampNow:
			set = append(set, quoteIdent(col.ColumnName)+" = now()")
			continue
		case stampUser:
			vals = append(vals, userID)
			set = append(set, quoteIdent(col.ColumnName)+" = "+s.Placeholder(len(vals)))
			continue
		}
		if !listed {
			continue
		}
		v, err := s.ExtractValue(changes, col)
		if err != nil {
			return err
		}
		vals = append(vals, v)
		set = append(set, quoteIdent(col.ColumnName)+" = "+s.Placeholder(len(vals)))
	}
	if named == 0 {
		return fmt.Errorf("patch on %s names no updatable column", s.Table.TableName)
	}
	if named != len(changes) {
		return fmt.Errorf("patch on %s names unknown columns", s.Table.TableName)
	}
	if len(key) != len(s.Table.Keys) {
		return fmt.Errorf("patch on %s requires exactly %d key columns", s.Table.TableName, len(s.Table.Keys))
	}
	var where []string
	for _, id := range s.Table.Keys {
		if !hasColumn(key, id) {
			return fmt.Errorf("patch on %s: missing key %s", s.Table.TableName, id.ColumnName)
		}
		v, err := s.ExtractValue(key, id)
		if err != nil {
			return err
		}
		vals = append(vals, v)
		where = append(where, quoteIdent(id.ColumnName)+" = "+s.Placeholder(len(vals)))
	}
	if applyPartner {
		vals = append(vals, partnerID)
		where = append(where, quoteIdent("partner_id")+" = "+s.Placeholder(len(vals)))
	}
	if applyPartnerUserScope {
		keyCol := s.Table.Keys[0].ColumnName
		vals = append(vals, partnerID)
		where = append(where, fmt.Sprintf("%s IN (SELECT user_id FROM %s WHERE partner_id = %s)",
			quoteIdent(keyCol), quoteIdent("partner_user"), s.Placeholder(len(vals))))
	}
	if useUserGuard {
		vals = append(vals, userID)
		where = append(where, quoteIdent("user_id")+" = "+s.Placeholder(len(vals)))
	}
	_, err := s.write(ctx, "UPDATE "+s.quotedTable()+" SET "+strings.Join(set, ", ")+" WHERE "+strings.Join(where, " AND ")+s.openRowGuard(),
		model.ChangeUpdate, "", vals, userID)
	return err
}

func (s *TableServicePgsql) isKeyColumn(name string) bool {
	for _, id := range s.Table.Keys {
		if id.ColumnName == name {
			return true
		}
	}
	return false
}

func hasColumn(m map[string]any, col *model.TableColumn) bool {
	if _, ok := m[col.ColumnName]; ok {
		return true
	}
	_, ok := m[col.PascalName]
	return ok
}

func (s *TableServicePgsql) Delete(ctx context.Context, partnerID int64, userID int, where map[string]any) error {
	if err := s.authorizeWrite(ctx, userID, "DELETE"); err != nil {
		return err
	}
	// PartnerUserScoped DELETE defense-in-depth: bar a PARTNER_ADMIN
	// from deleting a user_account belonging to another partner via a
	// crafted id. Same gate as Get; bypass for global-trust roles.
	applyPartnerUserScope := s.Table.PartnerUserScoped && userID > 0 && !s.IsGlobalRole(ctx, userID)
	if s.Table.PartnerSpecific {
		if where == nil {
			where = make(map[string]any)
		}
		scopePartnerFilter(where, partnerID, userID, s.IsGlobalRole(ctx, userID))
	}
	// UserSpecific DELETE is owner-locked unconditionally: even an admin's
	// explicit grant cannot remove another user's row via generic CRUD
	// (owner-locking rule). Force `user_id = caller` so a
	// caller-supplied ?user_id=<victim> cannot widen the delete to another
	// owner's row. Cross-user deletes belong in custom handlers.
	if s.Table.UserSpecific && userID > 0 {
		if where == nil {
			where = make(map[string]any)
		}
		where["user_id"] = userID
	}
	if len(where) == 0 {
		return fmt.Errorf("filter cannot be empty for delete operations")
	}
	var vals []any
	var sqlText string
	if len(where) == len(s.Table.Keys) && len(where) > 0 {
		match := true
		sortedVals := make([]any, len(s.Table.Keys))
		for i, col := range s.Table.Keys {
			if val, ok := where[col.ColumnName]; ok {
				sortedVals[i] = val
			} else {
				match = false
				break
			}
		}
		if match {
			sqlText = s.sqlDeleteByID
			vals = sortedVals
			if applyPartnerUserScope {
				keyCol := s.Table.Keys[0].ColumnName
				sqlText += fmt.Sprintf(" AND %s IN (SELECT user_id FROM %s WHERE partner_id = %s)",
					quoteIdent(keyCol), quoteIdent("partner_user"), s.Placeholder(len(vals)+1))
				vals = append(vals, partnerID)
			}
		}
	}
	if sqlText == "" {
		var conditions []string
		plcCnt := 1
		for k, v := range where {
			colName, ok := s.resolveColumnName(k)
			if !ok {
				return fmt.Errorf("invalid filter column: %s", k)
			}
			conditions = append(conditions, fmt.Sprintf("%s = %s", quoteIdent(colName), s.Placeholder(plcCnt)))
			vals = append(vals, v)
			plcCnt++
		}
		if applyPartnerUserScope {
			keyCol := s.Table.Keys[0].ColumnName
			conditions = append(conditions, fmt.Sprintf("%s IN (SELECT user_id FROM %s WHERE partner_id = %s)",
				quoteIdent(keyCol), quoteIdent("partner_user"), s.Placeholder(plcCnt)))
			vals = append(vals, partnerID)
		}
		sqlText = "DELETE FROM " + s.quotedTable() + " WHERE " + strings.Join(conditions, " AND ")
	}
	_, err := s.write(ctx, sqlText+s.openRowGuard(), model.ChangeDelete, "", vals, userID)
	return err
}

// authorizeWrite refuses a write the caller holds no grant for, and every
// generic write to the change log itself.
func (s *TableServicePgsql) authorizeWrite(ctx context.Context, userID int, action string) error {
	if allowed, _ := s.CheckPermission(ctx, model.UserPrincipal(userID), action); !allowed || s.Table.TableName == model.ChangeLogTable {
		return noAuthorization(action, s.Table.TableName)
	}
	return nil
}

// write runs one row statement and returns the RETURNING column's value of
// its first row (-1 without one). On a log_changes table it also hands every
// changed row's images to Changes before the write commits, so a failed
// record undoes the write.
func (s *TableServicePgsql) write(ctx context.Context, dml, action, returning string, args []any, userID int) (int64, error) {
	if !s.Table.LogChanges {
		if returning == "" {
			_, err := s.Client.Exec(ctx, dml, args...)
			return -1, err
		}
		var id int64
		err := s.Client.QueryRow(ctx, dml+" RETURNING "+returning, args...).Scan(&id)
		return id, err
	}
	if s.Changes == nil {
		return -1, fmt.Errorf("change log: %s logs changes but no change log is configured", s.Table.TableName)
	}
	if beginner, ok := s.Client.(interface {
		Begin(context.Context) (pgx.Tx, error)
	}); ok {
		tx, err := beginner.Begin(ctx)
		if err != nil {
			return -1, err
		}
		id, err := s.WithTx(tx).writeLogged(ctx, dml, action, returning, args, userID)
		if err == nil {
			err = tx.Commit(ctx)
		}
		if err != nil {
			return -1, errors.Join(err, tx.Rollback(context.WithoutCancel(ctx)))
		}
		return id, nil
	}
	return s.writeLogged(ctx, dml, action, returning, args, userID)
}

func (s *TableServicePgsql) writeLogged(ctx context.Context, dml, action, returning string, args []any, userID int) (int64, error) {
	rows, err := s.Client.Query(ctx, s.changedRowsSQL(dml, action, returning), args...)
	if err != nil {
		return -1, err
	}
	var changed [][]any
	for rows.Next() {
		values, err := rows.Values()
		if err != nil {
			rows.Close()
			return -1, err
		}
		changed = append(changed, values)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return -1, err
	}
	id := int64(-1)
	for i, row := range changed {
		if i == 0 && returning != "" {
			id = common.AsInt64(row[0])
		}
		change := &model.TableChangeLog{TableName: s.Table.TableName, RecordKey: common.AsString(row[1]), Action: action,
			PartnerID: common.AsInt64(row[4]), CreatedBy: userID, RequestID: common.RequestIDFromContext(ctx)}
		if err := errors.Join(s.rowImage(row[2], &change.OldData), s.rowImage(row[3], &change.NewData)); err != nil {
			return -1, err
		}
		if err := s.Changes.LogChange(ctx, change); err != nil {
			return -1, err
		}
	}
	return id, nil
}

// rowImage decodes a JSON row image into image; NULL leaves it nil.
func (s *TableServicePgsql) rowImage(v any, image *map[string]any) error {
	if v == nil {
		return nil
	}
	if err := json.Unmarshal([]byte(common.AsString(v)), image); err != nil {
		return fmt.Errorf("change log: decode %s row image: %w", s.Table.TableName, err)
	}
	return nil
}

// changedRowsSQL wraps dml to return, per changed row: the RETURNING column,
// the key joined by "/", the old and new images without secret columns, and
// partner_id. The statement snapshot predates the write, so a row joined back
// from the table is the old one.
func (s *TableServicePgsql) changedRowsSQL(dml, action, returning string) string {
	keys := make([]string, len(s.Table.Keys))
	join := make([]string, len(s.Table.Keys))
	for i, key := range s.Table.Keys {
		keys[i] = "c." + quoteIdent(key.ColumnName)
		join[i] = "o." + quoteIdent(key.ColumnName) + " = " + keys[i]
	}
	partner, redact := "NULL", ""
	var secrets []string
	for _, col := range s.Table.Columns {
		if col.ColumnName == "partner_id" {
			partner = "c." + quoteIdent(col.ColumnName)
		}
		if col.DisplayMode == model.DisplaySecret {
			secrets = append(secrets, quoteSQLString(col.ColumnName))
		}
	}
	if len(secrets) > 0 {
		redact = " - ARRAY[" + strings.Join(secrets, ", ") + "]"
	}
	oldData, newData, from := "NULL", "(to_jsonb(c)"+redact+")::text", "changed c"
	switch action {
	case model.ChangeUpdate:
		oldData = "(to_jsonb(o)" + redact + ")::text"
		from += " LEFT JOIN " + s.quotedTable() + " o ON " + strings.Join(join, " AND ")
	case model.ChangeDelete:
		oldData, newData = newData, oldData
	}
	id := "-1"
	if returning != "" {
		id = "c." + returning
	}
	return "WITH changed AS (" + dml + " RETURNING *) SELECT " + id + ", concat_ws('/', " + strings.Join(keys, ", ") + "), " +
		oldData + ", " + newData + ", " + partner + " FROM " + from
}

func (s *TableServicePgsql) Post(ctx context.Context, partnerID int64, userID int, data ...any) error {
	if len(data) == 0 {
		return nil
	}
	if s.Table == nil {
		return fmt.Errorf("table not defined")
	}
	for _, item := range data {
		itemVal := reflect.ValueOf(item)
		isMap := itemVal.Kind() == reflect.Map
		filter := make(map[string]any)
		for _, id := range s.Table.Keys {
			if isMap {
				m := item.(map[string]any)
				if v, ok := m[id.PascalName]; ok {
					filter[id.ColumnName] = v
				} else if v, ok := m[id.ColumnName]; ok {
					filter[id.ColumnName] = v
				}
			} else {
				filter[id.ColumnName] = itemVal.FieldByName(id.PascalName).Interface()
			}
		}
		existing, err := s.Get(ctx, partnerID, userID, filter, "")
		if err != nil {
			return fmt.Errorf("failed to check record status: %w", err)
		}
		if len(existing) > 0 {
			if err := s.Update(ctx, partnerID, userID, item); err != nil {
				return fmt.Errorf("failed to update record: %w", err)
			}
		} else {
			if _, err := s.Insert(ctx, partnerID, userID, item); err != nil {
				return fmt.Errorf("failed to insert record: %w", err)
			}
		}
	}
	return nil
}

var _ port.TableService = (*TableServicePgsql)(nil)
var _ port.PagedTableService = (*TableServicePgsql)(nil)

func noAuthorization(action, table string) *model.AppError {
	err := model.NewForbidden(model.NoAuthorizationMessage)
	err.Detail = "no authorization for " + action + " on " + table
	return err
}
