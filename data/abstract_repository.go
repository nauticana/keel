package data

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
)

const (
	QGetColumns        = "get_columns"
	QGetPrimaryKeys    = "get_primary_keys"
	QGetForeignKeys    = "get_foreign_keys"
	QGetFkLookupStyles = "get_fk_lookup_styles"
	QGetColumnDisplay  = "get_column_display"
	QGetTableSettings  = "get_table_settings"
	QGetSequenceUsage  = "get_sequence_usage"
)

type AbstractRepository struct {
	TableServices    map[string]port.TableService
	TableDefinitions map[string]*model.TableDefinition
	ForeignKeys      map[string]*model.ForeignKey
	QuerySvc         port.QueryService
	// GrantCatalog resolves each principal kind's grant SQL; nil uses DefaultGrantCatalog.
	GrantCatalog port.GrantCatalog
	// AuthQuery carries the generated authorization templates. Populated by
	// concrete repository Init (pgsql/repository.go) so CheckActionPermission
	// can reuse it across calls. Equivalent to the AuthQuery each
	// AbstractTableService is given; promoted to the repository layer
	// so middleware that operates outside any specific TableService
	// (custom action handlers, report dispatchers) can run the same
	// permission check.
	AuthQuery        port.QueryService
	IdGenerator      port.BigintGenerator
	ConnectFn        func(ctx context.Context) error
	LoadColumnsFn    func(ctx context.Context) (map[string][]*model.TableColumn, error)
	CreateTableSvcFn func(ctx context.Context, table *model.TableDefinition) port.TableService

	// PartnerTableName is the tenant root a partner_id column must reach,
	// directly or through partner-specific parents, to make its table
	// PartnerSpecific. Defaults to "business_partner".
	PartnerTableName string

	// UserTableName is the user-account table whose presence as a
	// parent in a child's FK graph (on a column literally named
	// `user_id`) marks the child as UserSpecific — auto-filtering
	// CRUD by the authenticated user's id. Defaults to
	// "user_account". Tables that own a different user FK column
	// (rider_id, driver_id, payer_id, cancelled_by_user_id, ...)
	// are intentionally NOT auto-scoped — those are multi-actor
	// and need custom handlers.
	UserTableName string
}

// Grants returns the injected catalog, or the process default.
// EndedReadOnlyTables are the effective-dated tables whose rows become
// read-only once endda is set.
var EndedReadOnlyTables = []string{"partner_user", "user_permission"}

func (r *AbstractRepository) Grants() port.GrantCatalog {
	if r.GrantCatalog == nil {
		return DefaultGrantCatalog
	}
	return r.GrantCatalog
}

// partnerTable returns the configured tenant-root table name,
// defaulting to "business_partner" when unset.
func (r *AbstractRepository) partnerTable() string {
	if r.PartnerTableName == "" {
		return "business_partner"
	}
	return r.PartnerTableName
}

// userTable returns the configured user-account table name,
// defaulting to "user_account" when unset.
func (r *AbstractRepository) userTable() string {
	if r.UserTableName == "" {
		return "user_account"
	}
	return r.UserTableName
}

// IsGlobalRole reports whether userID holds an is_global role, whose
// mandate is cross-partner data management. Drives the bypass on partner-scoped
// row filters such as user_account's PartnerUserScoped flag.
//
// Returns false on any error (query failure, missing AuthQuery, invalid
// userID) — fail-closed so a broken permission lookup applies the
// stricter scope rather than silently granting cross-partner read.
//
// Takes a user id rather than a Principal: it decides row scoping next to the
// same id used as the row filter itself, not who the acting subject is.
func (r *AbstractRepository) IsGlobalRole(ctx context.Context, userID int) bool {
	if userID <= 0 || r.AuthQuery == nil {
		return false
	}
	res, err := r.AuthQuery.Query(ctx, QCheckGlobalRole, userID, common.SecondFactorPassed(ctx))
	if err != nil {
		return false
	}
	return len(res.Rows) > 0
}

// CheckActionPermission answers one (authObject, action, scope) question for
// principal with the GrantSet.Allows rule. Only exact and '*' low_limit values
// match (KR-003).
func (r *AbstractRepository) CheckActionPermission(ctx context.Context, principal model.Principal, authObject, action, scope string) (bool, bool) {
	if authObject == "" || action == "" || r.AuthQuery == nil {
		return false, false
	}
	catalog := r.Grants()
	principal.SecondFactor = principal.SecondFactor || common.SecondFactorPassed(ctx)
	args, err := catalog.Args(principal)
	if err != nil {
		return false, false
	}
	args = append([]any{authObject, action}, append(args, scope)...)
	res, err := r.AuthQuery.Query(ctx, catalog.CheckQuery(principal.Kind), args...)
	if err != nil {
		return false, false
	}
	var grants model.GrantSet
	for _, rec := range res.Rows {
		grants.Add(authObject, action, common.AsString(rec[0]), common.AsBool(rec[2]))
	}
	return grants.Allows(authObject, action, scope)
}

// ActionGrants reads every active grant of principal in one query, for callers
// that ask many CheckActionPermission questions of the same principal.
func (r *AbstractRepository) ActionGrants(ctx context.Context, principal model.Principal) (model.GrantSet, error) {
	if r.AuthQuery == nil {
		return model.GrantSet{}, fmt.Errorf("data: authorization query service is not initialized")
	}
	catalog := r.Grants()
	principal.SecondFactor = principal.SecondFactor || common.SecondFactorPassed(ctx)
	args, err := catalog.Args(principal)
	if err != nil {
		return model.GrantSet{}, err
	}
	res, err := r.AuthQuery.Query(ctx, catalog.ReadQuery(principal.Kind), args...)
	if err != nil {
		return model.GrantSet{}, err
	}
	var grants model.GrantSet
	for _, rec := range res.Rows {
		if len(rec) < 5 {
			return model.GrantSet{}, fmt.Errorf("data: %s returned %d columns, want 5", catalog.ReadQuery(principal.Kind), len(rec))
		}
		grants.Add(common.AsString(rec[0]), common.AsString(rec[1]), common.AsString(rec[2]), common.AsBool(rec[4]))
	}
	return grants, nil
}

func (r *AbstractRepository) Init(ctx context.Context) error {
	if err := r.ConnectFn(ctx); err != nil {
		return err
	}
	r.TableDefinitions = make(map[string]*model.TableDefinition)
	r.TableServices = make(map[string]port.TableService)

	columns, err := r.LoadColumnsFn(ctx)
	if err != nil {
		return err
	}
	for tableName, cols := range columns {
		table := &model.TableDefinition{
			TableName:  tableName,
			PascalName: common.PascalCase(tableName),
			Caption:    common.TitleCase(tableName),
			Columns:    cols,
			Children:   []*model.ForeignKey{},
		}
		r.TableDefinitions[tableName] = table
	}

	primaryKeys, err := r.LoadPrimaryKeys(ctx)
	if err != nil {
		return err
	}
	for tableName, keys := range primaryKeys {
		table := r.TableDefinitions[tableName]
		table.Keys = make([]*model.TableColumn, len(keys))
		for i, coln := range keys {
			for _, col := range table.Columns {
				if col.ColumnName == coln {
					col.IsKey = true
					table.Keys[i] = col
					break
				}
			}
		}
	}

	fkResult, err := r.GetForeignKeys(ctx)
	if err != nil {
		return err
	}
	lookupStyles, err := r.loadFkLookupStyles(ctx)
	if err != nil {
		return err
	}
	if err := r.LoadForeignKeys(ctx, fkResult, lookupStyles); err != nil {
		// P1-38: this error was previously discarded, leaving Init
		// to silently continue with a partial FK graph. Surface it
		// so misconfigured schemas fail fast at boot.
		return fmt.Errorf("load foreign keys: %w", err)
	}
	if err := r.applyColumnDisplay(ctx); err != nil {
		return err
	}
	if err := r.applyTableSettings(ctx); err != nil {
		return err
	}

	// Mark the user-account table for partner_user-mediated row scoping.
	// pgsql.TableServicePgsql.Get / Delete consult this flag and inject
	// `id IN (SELECT user_id FROM partner_user WHERE partner_id = $N)`
	// when the caller is not an is_global role holder. Auto-detection here
	// (rather than a schema YAML opt-in) means a single line covers
	// every downstream that follows keel's user_account convention.
	if userTable := r.TableDefinitions[r.userTable()]; userTable != nil {
		userTable.PartnerUserScoped = true
	}
	for _, name := range EndedReadOnlyTables {
		if table := r.TableDefinitions[name]; table != nil {
			table.EndedReadOnly = true
		}
	}

	for tableName, table := range r.TableDefinitions {
		if len(table.Keys) == 0 || len(table.Columns) == 0 {
			delete(r.TableDefinitions, tableName)
			continue
		}
		r.TableServices[tableName] = r.CreateTableSvcFn(ctx, table)
		if err := r.TableServices[tableName].Init(); err != nil {
			return err
		}
	}
	return nil
}

func (r *AbstractRepository) GetTableDefinitions() map[string]*model.TableDefinition {
	return r.TableDefinitions
}

func (r *AbstractRepository) GetTableDefinition(tableName string) *model.TableDefinition {
	return r.TableDefinitions[tableName]
}

func (r *AbstractRepository) GetTableService(tableName string) port.TableService {
	return r.TableServices[tableName]
}

func (r *AbstractRepository) GetForeignKey(consName string) *model.ForeignKey {
	return r.ForeignKeys[consName]
}

func (r *AbstractRepository) LoadPrimaryKeys(ctx context.Context) (map[string][]string, error) {
	result := make(map[string][]string)
	res, err := r.QuerySvc.Query(ctx, QGetPrimaryKeys, *common.DBschema)
	if err != nil {
		return nil, err
	}
	for _, rec := range res.Rows {
		tableName := strings.ToLower(common.AsString(rec[0]))
		position := common.AsInt32(rec[1])
		columnName := strings.ToLower(common.AsString(rec[2]))
		if position == 1 {
			result[tableName] = []string{columnName}
		} else {
			result[tableName] = append(result[tableName], columnName)
		}
	}
	return result, nil
}

// loadFkLookupStyles fetches constraint_name -> lookup_style from foreign_key_lookup.
// "D" = dropdown (select), "S" = search popup, "H" = hidden.
func (r *AbstractRepository) loadFkLookupStyles(ctx context.Context) (map[string]string, error) {
	styles := make(map[string]string)
	res, err := r.QuerySvc.Query(ctx, QGetFkLookupStyles)
	if err != nil {
		return styles, nil // non-fatal: if table missing, treat as no styles configured
	}
	for _, rec := range res.Rows {
		styles[common.AsString(rec[0])] = common.AsString(rec[1])
	}
	return styles, nil
}

// applyColumnDisplay overlays column_display_attribute rows onto the loaded
// columns. It runs after the foreign keys are loaded because a currency_path
// is resolved through them.
func (r *AbstractRepository) applyColumnDisplay(ctx context.Context) error {
	res, err := r.QuerySvc.Query(ctx, QGetColumnDisplay)
	if err != nil {
		return fmt.Errorf("load column display attributes: %w", err)
	}
	for _, rec := range res.Rows {
		table := r.TableDefinitions[strings.ToLower(common.AsString(rec[0]))]
		if table == nil {
			continue
		}
		col := table.Column(strings.ToLower(common.AsString(rec[1])))
		if col == nil {
			continue
		}
		col.DisplayMode = strings.ToUpper(strings.TrimSpace(common.AsString(rec[2])))
		col.DisplayWidth = common.AsInt32(rec[3])
		col.DisplayRows = common.AsInt32(rec[4])
		col.CurrencyPath = strings.TrimSpace(common.AsString(rec[5]))
		if col.CurrencyPath != "" {
			if err := r.checkCurrencyPath(table, col); err != nil {
				return fmt.Errorf("column_display_attribute %s.%s currency_path %q: %w", table.TableName, col.ColumnName, col.CurrencyPath, err)
			}
		}
	}
	return nil
}

// applyTableSettings overlays table_setting rows onto the loaded tables.
func (r *AbstractRepository) applyTableSettings(ctx context.Context) error {
	res, err := r.QuerySvc.Query(ctx, QGetTableSettings)
	if err != nil {
		return fmt.Errorf("load table settings: %w", err)
	}
	for _, rec := range res.Rows {
		if table := r.TableDefinitions[strings.ToLower(common.AsString(rec[0]))]; table != nil {
			table.LogChanges = common.AsBool(rec[1])
		}
	}
	return nil
}

// checkCurrencyPath follows the path's parent-table segments from the money
// column's table, each through the one foreign key to that parent, to the
// table whose last segment names the currency column.
func (r *AbstractRepository) checkCurrencyPath(table *model.TableDefinition, col *model.TableColumn) error {
	if col.DataType != model.DT_BIGINT {
		return fmt.Errorf("money column is %s, not %s", col.DataType, model.DT_BIGINT)
	}
	parts := strings.Split(col.CurrencyPath, ".")
	for _, name := range parts[:len(parts)-1] {
		var parent *model.TableDefinition
		for _, fk := range table.Parents {
			if fk.ParentTable != name {
				continue
			}
			if parent != nil {
				return fmt.Errorf("%s has more than one foreign key to %s", table.TableName, name)
			}
			parent = fk.Parent
		}
		if parent == nil {
			return fmt.Errorf("%s has no foreign key to %s", table.TableName, name)
		}
		table = parent
	}
	if table.Column(parts[len(parts)-1]) == nil {
		return fmt.Errorf("%s has no column %s", table.TableName, parts[len(parts)-1])
	}
	return nil
}

func (r *AbstractRepository) LoadForeignKeys(ctx context.Context, res *model.QueryResult, lookupStyles map[string]string) error {
	r.ForeignKeys = make(map[string]*model.ForeignKey)
	columns := make(map[string][]string)
	parentColumns := make(map[string][]string)
	var fk *model.ForeignKey
	for _, rec := range res.Rows {
		childName := strings.ToLower(common.AsString(rec[1]))
		position := common.AsInt32(rec[2])
		columnName := strings.ToLower(common.AsString(rec[3]))
		childTable := r.TableDefinitions[childName]
		if childTable == nil {
			return fmt.Errorf("table %s not defined", childName)
		}
		constraintName := common.AsString(rec[0])
		parentColumns[constraintName] = append(parentColumns[constraintName], strings.ToLower(common.AsString(rec[5])))
		if position == 1 {
			parentName := common.AsString(rec[4])
			parentTable := r.TableDefinitions[parentName]
			if parentTable == nil {
				return fmt.Errorf("table %s not defined", parentName)
			}
			columns[constraintName] = []string{columnName}
			fk = &model.ForeignKey{
				Parent:         parentTable,
				Child:          childTable,
				ParentTable:    parentTable.TableName,
				ChildTable:     childTable.TableName,
				PascalName:     common.PascalCase(constraintName),
				ConstraintName: constraintName,
				LookupStyle:    lookupStyles[constraintName],
			}
			r.ForeignKeys[constraintName] = fk
			parentTable.Children = append(parentTable.Children, fk)
			childTable.Parents = append(childTable.Parents, fk)
			// UserSpecific opt-in: parent is the user-account table AND
			// the FK column is literally named `user_id`. The column
			// check stops multi-actor tables (ride.rider_id, ride.
			// cancelled_by_user_id, ride_payment.payer_id, ...) from
			// being auto-scoped — those need custom handlers because
			// the "owner" depends on which actor is calling.
			if parentName == r.userTable() && columnName == "user_id" {
				childTable.UserSpecific = true
			}
		} else {
			columns[constraintName] = append(columns[constraintName], columnName)
		}
	}

	// Fewer-column FKs first: on a shared last column the composite relation wins.
	names := make([]string, 0, len(r.ForeignKeys))
	for name := range r.ForeignKeys {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		li, lj := len(columns[names[i]]), len(columns[names[j]])
		if li != lj {
			return li < lj
		}
		return names[i] < names[j]
	})
	for _, name := range names {
		fk := r.ForeignKeys[name]
		fkCols := columns[name]
		fk.ChildColumns = make([]*model.TableColumn, len(fkCols))
		fk.Columns = fkCols
		for _, colName := range parentColumns[name] {
			col := fk.Parent.Column(colName)
			if col == nil {
				return fmt.Errorf("foreign key %s references unknown column %s.%s", fk.ConstraintName, fk.ParentTable, colName)
			}
			fk.ParentColumns = append(fk.ParentColumns, col)
		}
		cnt := 0
		for i, fkCol := range fkCols {
			for _, col := range fk.Child.Columns {
				if col.ColumnName == fkCol {
					fk.ChildColumns[cnt] = col
					cnt++
					// Only the last FK column carries the lookup binding; leading columns are ancestor scope.
					if i == len(fkCols)-1 {
						col.LookupTable = fk.Parent.TableName
						if fk.LookupStyle == "D" {
							col.InputType = "select"
						}
						col.LookupStyle = fk.LookupStyle
					}
					break
				}
			}
		}
		if len(fk.ParentColumns) != len(fkCols) || cnt != len(fkCols) {
			return fmt.Errorf("foreign key %s has mismatched child and parent columns", fk.ConstraintName)
		}
	}
	if root := r.TableDefinitions[r.partnerTable()]; root != nil {
		r.markPartnerSpecific(root)
	}
	return nil
}

// markPartnerSpecific flags, below parent, every table whose foreign key to it
// includes a partner_id column, at any depth and any key position. The partner
// root itself stays unflagged; a table reaching the partner only through another
// column (agency_partner_id) is multi-actor and stays unflagged too.
func (r *AbstractRepository) markPartnerSpecific(parent *model.TableDefinition) {
	for _, fk := range parent.Children {
		if fk.Child.PartnerSpecific || !slices.Contains(fk.Columns, "partner_id") {
			continue
		}
		fk.Child.PartnerSpecific = true
		r.markPartnerSpecific(fk.Child)
	}
}

func (r *AbstractRepository) GetForeignKeys(ctx context.Context) (*model.QueryResult, error) {
	result, err := r.QuerySvc.Query(ctx, QGetForeignKeys, *common.DBschema)
	if err != nil {
		return nil, fmt.Errorf("failed to load foreign keys: %w", err)
	}
	return result, nil
}

func (r *AbstractRepository) TypeScriptTables(baseclass string, indent int) []*[]byte {
	space := "                "
	indsp := space[0:indent]
	tables := make([]*[]byte, len(r.TableDefinitions))
	i := 0
	for _, table := range r.TableDefinitions {
		b := []byte(table.TypeScriptWithChildren(baseclass, indsp))
		tables[i] = &b
		i++
	}
	return tables
}
