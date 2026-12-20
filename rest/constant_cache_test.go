package rest

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestGetConstantCacheKeepsDisplayOrder(t *testing.T) {
	captions, order, err := (&RestService{qs: fakeConstantQuery{}}).GetConstantCache(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if captions["size"]["M"] != "Medium" || captions["empty"] == nil {
		t.Fatalf("captions = %v", captions)
	}
	if !slices.Equal(order["size"], []string{"S", "M", "L"}) {
		t.Fatalf("order = %v", order["size"])
	}
	if !strings.HasSuffix(restQueries[qConstantValue], "ORDER BY constant_id, display_order, value") {
		t.Fatalf("query = %s", restQueries[qConstantValue])
	}
}
