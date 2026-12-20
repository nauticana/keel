package rest

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestGetConstantCacheKeepsDisplayOrder(t *testing.T) {
	constants, err := (&RestService{qs: fakeConstantQuery{}}).GetConstantCache(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(constants)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"empty":[],"size":[{"value":"S","caption":"Small"},{"value":"M","caption":"Medium"},{"value":"L","caption":"Large"}]}`
	if string(got) != want {
		t.Fatalf("constants = %s", got)
	}
	if !strings.HasSuffix(restQueries[qConstantValue], "ORDER BY constant_id, display_order, caption, value") {
		t.Fatalf("query = %s", restQueries[qConstantValue])
	}
}
