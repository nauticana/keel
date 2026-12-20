package rest

import (
	"context"

	"github.com/nauticana/keel/model"
)

// fakeConstantQuery answers the constant queries; values come in display order.
type fakeConstantQuery struct{}

func (fakeConstantQuery) GenID() int64 { return 0 }

func (fakeConstantQuery) Query(_ context.Context, name string, _ ...any) (*model.QueryResult, error) {
	if name == qConstantHeader {
		return &model.QueryResult{Rows: [][]any{{"size", "Size"}, {"empty", "Empty"}}}, nil
	}
	return &model.QueryResult{Rows: [][]any{{"size", "S", "Small"}, {"size", "M", "Medium"}, {"size", "L", "Large"}}}, nil
}
