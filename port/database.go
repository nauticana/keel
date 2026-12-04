package port

import (
	"context"

	"github.com/nauticana/keel/model"
)

type DatabaseRepository interface {
	Connect(ctx context.Context) error
	Init(ctx context.Context) error
	GetQueryService(ctx context.Context, queries map[string]string) QueryService
	CreateTableService(ctx context.Context, table *model.TableDefinition) TableService
	GetTableService(tableName string) TableService
	GetTableDefinition(tableName string) *model.TableDefinition
	GetTableDefinitions() map[string]*model.TableDefinition
	GetForeignKey(consName string) *model.ForeignKey
	LoadColumns(ctx context.Context) (map[string][]*model.TableColumn, error)
	LoadPrimaryKeys(ctx context.Context) (map[string][]string, error)
	GetForeignKeys(ctx context.Context) (*model.QueryResult, error)
	TypeScriptTables(baseclass string, indent int) []*[]byte
	BeginTx(ctx context.Context, queries map[string]string) (TxQueryService, error)

	// CheckActionPermission returns (allowed, ownScope) for an
	// arbitrary (authorization_object, action) pair scoped to the given
	// scope string (typically a table_name or "*"). Generalises the
	// table-bound TableService.CheckPermission helper so custom action
	// middleware (TableAction buttons, report dispatchers, etc.) can
	// gate any object/action — not just "TABLE"/CRUD. Returns false
	// when the principal's kind is unregistered or the auth query is unwired.
	CheckActionPermission(ctx context.Context, principal model.Principal, authObject, action, scope string) (bool, bool)

	// ChangeLog is the store of table changes; nil when none is configured.
	ChangeLog() TableLogger

	// ActionGrants reads all of a principal's grants in one query; its Allows
	// answers exactly as CheckActionPermission does.
	ActionGrants(ctx context.Context, principal model.Principal) (model.GrantSet, error)

	// RunInTx executes fn inside a database transaction. fn receives a
	// TxView that yields TableService instances bound to the in-flight
	// tx — every call through that view ends up in the same DB
	// transaction as the others. Commits when fn returns nil; rolls
	// back on any error or panic. Used by RelationAPI.Post to ship a
	// parent + children write batch atomically (P1-35).
	RunInTx(ctx context.Context, fn func(view TxView) error) error
}

// TxView yields TableService values bound to an in-flight transaction.
// Implementations are produced by DatabaseRepository.RunInTx; consumers
// do not construct them directly.
//
// All TableService objects returned by Table share the same underlying
// transaction, so writes against them commit (or roll back) together.
type TxView interface {
	// Table returns a transaction-bound TableService for the given
	// table name, or nil when no service is registered for it. The
	// returned value is only valid for the duration of the
	// surrounding RunInTx callback.
	Table(name string) TableService
}

// TxQueryView is an optional TxView capability for downstream transactional
// validation hooks that need named SQL in addition to generic TableService
// operations. PostgreSQL repositories implement it; custom repositories can
// opt in without widening the base TxView interface.
type TxQueryView interface {
	TxView
	QueryService(queries map[string]string) QueryService
}
