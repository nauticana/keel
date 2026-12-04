package data

import (
	"context"
	"errors"
	"testing"

	"github.com/nauticana/keel/model"
)

func TestApplyTableSettings(t *testing.T) {
	repo := &AbstractRepository{
		TableDefinitions: map[string]*model.TableDefinition{"role": {TableName: "role"}, "other": {TableName: "other"}},
		QuerySvc:         displayRows{rows: [][]any{{"ROLE", true}, {"missing", true}}},
	}
	if err := repo.applyTableSettings(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !repo.TableDefinitions["role"].LogChanges || repo.TableDefinitions["other"].LogChanges {
		t.Errorf("role %v, other %v; want only role logged", repo.TableDefinitions["role"].LogChanges, repo.TableDefinitions["other"].LogChanges)
	}
	repo.QuerySvc = displayRows{err: errors.New("relation missing")}
	if err := repo.applyTableSettings(context.Background()); err == nil {
		t.Error("a failed settings read must fail start-up")
	}
}
