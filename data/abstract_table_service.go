package data

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
)

type AbstractTableService struct {
	Table       *model.TableDefinition
	AuthQuery   port.QueryService
	IdGenerator port.BigintGenerator
	// Grants resolves each principal kind's grant SQL; nil uses DefaultGrantCatalog.
	Grants port.GrantCatalog
}

// grants returns the injected catalog, or the process default.
func (s *AbstractTableService) grants() port.GrantCatalog {
	if s.Grants == nil {
		return DefaultGrantCatalog
	}
	return s.Grants
}

func (s *AbstractTableService) GetTable() *model.TableDefinition {
	return s.Table
}

// IsGlobalRole reports whether userID holds an is_global role. Used by partner-scoped CRUD paths (e.g. pgsql.Get on a
// PartnerUserScoped table) to decide whether the caller can read across
// partners.
//
// Fail-closed: returns false on any query error or missing AuthQuery so
// a misconfigured deployment applies the stricter scope rather than
// silently granting cross-partner read.
func (s *AbstractTableService) IsGlobalRole(ctx context.Context, userID int) bool {
	if s.AuthQuery == nil || userID <= 0 {
		return false
	}
	res, err := s.AuthQuery.Query(ctx, QCheckGlobalRole, userID, common.SecondFactorPassed(ctx))
	if err != nil {
		return false
	}
	return len(res.Rows) > 0
}

// CheckPermission returns (allowed, ownScope). ownScope=true tells the SQL layer to auto-inject the UserSpecific / PartnerSpecific row filter. A matching grant with bypass_scope=TRUE returns ownScope=false (admin opt-in for cross-user audit / review).
func (s *AbstractTableService) CheckPermission(ctx context.Context, principal model.Principal, action string) (bool, bool) {
	if s.AuthQuery == nil || action == "" {
		return false, false
	}
	catalog := s.grants()
	principal.SecondFactor = principal.SecondFactor || common.SecondFactorPassed(ctx)
	args, err := catalog.Args(principal)
	if err != nil {
		return false, false
	}
	args = append([]any{"TABLE", action}, append(args, s.Table.TableName)...)
	res, err := s.AuthQuery.Query(ctx, catalog.CheckQuery(principal.Kind), args...)
	if err != nil {
		return false, false
	}
	if len(res.Rows) == 0 {
		return false, false
	}
	allowed := false
	bypassScope := false
	for _, rec := range res.Rows {
		lowLimit := common.AsString(rec[0])
		rowBypass := common.AsBool(rec[2])
		// Only an exact table name or '*' grants (KR-003); the check fails
		// safe if the grant query is ever widened.
		if lowLimit == s.Table.TableName || lowLimit == "*" {
			allowed = true
			if rowBypass {
				bypassScope = true
			}
		}
	}
	if !allowed {
		return false, false
	}
	return true, !bypassScope
}

// ExtractValue reads col from a struct or a decoded JSON map. A JSON number,
// string or float bound to an integer column becomes an exact int64, and a
// fractional or inexact one is a 400; any other JSON number binds as its text.
func (s *AbstractTableService) ExtractValue(item any, col *model.TableColumn) (any, error) {
	val := reflect.ValueOf(item)
	var v any
	if val.Kind() == reflect.Map {
		m := item.(map[string]any)
		mv, ok := m[col.PascalName]
		if !ok {
			mv, ok = m[col.ColumnName]
		}
		if !ok {
			return nil, nil
		}
		v = mv
	} else {
		f := val.FieldByName(col.PascalName)
		if !f.IsValid() {
			return nil, nil // struct has no field for this column → SQL NULL, not a panic
		}
		v = f.Interface()
	}
	var text string
	switch n := v.(type) {
	case string:
		// A form sends "" for a cleared field; for a non-text column that maps
		// to SQL NULL — Postgres can't cast '' to bigint/numeric/bool/timestamp.
		if n == "" && col.DataType != model.DT_STRING && col.DataType != model.DT_TEXT {
			return nil, nil
		}
		text = n
	case json.Number:
		text = string(n)
	case float32, float64:
		if !col.IsInteger() {
			return v, nil
		}
		i, ok := common.AsInt64OK(v)
		if !ok {
			return nil, model.NewBadRequest(fmt.Sprintf("%s must be an integer", col.ColumnName))
		}
		return i, nil
	default:
		return v, nil
	}
	if !col.IsInteger() {
		return text, nil
	}
	i, ok := common.AsInt64OK(text)
	if !ok {
		return nil, model.NewBadRequest(fmt.Sprintf("%s must be an integer", col.ColumnName))
	}
	return i, nil
}
