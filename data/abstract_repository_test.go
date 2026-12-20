package data

import (
	"context"
	"errors"
	"testing"

	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/model"
	"github.com/nauticana/keel/port"
)

// grantRows answers the generated check and read queries from fixed grants,
// counting each query as the database would see it.
type grantRows struct {
	port.QueryService
	grants  []testGrant
	queries int
	fail    bool
	columns int // read-query width; 0 means 5
}

type testGrant struct {
	object, action, lowLimit string
	bypass                   bool
	secondFactor             bool // granted by a role flagged requires_second_factor
}

func (g *grantRows) Query(_ context.Context, name string, args ...any) (*model.QueryResult, error) {
	g.queries++
	if g.fail {
		return nil, errors.New("connection refused")
	}
	res := &model.QueryResult{}
	switch name {
	case DefaultGrantCatalog.CheckQuery(model.PrincipalUser):
		object, action, passed, scope := args[0], args[1], args[3].(bool), args[4]
		for _, gr := range g.grants {
			if gr.object == object && gr.action == action && (gr.lowLimit == scope || gr.lowLimit == "*") && (passed || !gr.secondFactor) {
				res.Rows = append(res.Rows, []any{gr.lowLimit, nil, gr.bypass})
			}
		}
	case DefaultGrantCatalog.ReadQuery(model.PrincipalUser):
		for _, gr := range g.grants {
			if gr.secondFactor && !args[1].(bool) {
				continue
			}
			row := []any{gr.object, gr.action, gr.lowLimit, nil, gr.bypass}
			if g.columns > 0 {
				row = row[:g.columns]
			}
			res.Rows = append(res.Rows, row)
		}
	default:
		return nil, errors.New("unexpected query " + name)
	}
	return res, nil
}

// A role flagged requires_second_factor grants only to a principal that passed
// one, whether the principal says so or the context's session does.
func TestSecondFactorRoleNeedsSecondFactor(t *testing.T) {
	repo := &AbstractRepository{AuthQuery: &grantRows{grants: []testGrant{{object: "PAYOUT", action: "APPROVE", lowLimit: "*", secondFactor: true}}}}
	plain, passed := context.Background(), context.WithValue(context.Background(), common.SecondFactor, true)
	for name, tc := range map[string]struct {
		ctx       context.Context
		principal model.Principal
		want      bool
	}{
		"no second factor": {plain, model.UserPrincipal(7), false},
		"session passed":   {passed, model.UserPrincipal(7), true},
		"principal passed": {plain, model.Principal{Kind: model.PrincipalUser, ID: 7, SecondFactor: true}, true},
	} {
		if got, _ := repo.CheckActionPermission(tc.ctx, tc.principal, "PAYOUT", "APPROVE", "x"); got != tc.want {
			t.Errorf("%s: check = %v, want %v", name, got, tc.want)
		}
		grants, err := repo.ActionGrants(tc.ctx, tc.principal)
		if got, _ := grants.Allows("PAYOUT", "APPROVE", "x"); err != nil || got != tc.want {
			t.Errorf("%s: grants = %v (%v), want %v", name, got, err, tc.want)
		}
	}
}

func TestActionGrantsMatchesCheckActionPermission(t *testing.T) {
	qs := &grantRows{grants: []testGrant{
		{object: "TABLE", action: "READ", lowLimit: "*"},
		{object: "TABLE", action: "UPDATE", lowLimit: "invoice"},
		{object: "REPORT", action: "RUN", lowLimit: "sales"},
		{object: "REPORT", action: "RUN", lowLimit: "*"},
		{object: "REPORT", action: "EXPORT", lowLimit: "sal*"},
		{object: "MCP", action: "CALL", lowLimit: "*"},
		{object: "AUDIT", action: "READ", lowLimit: "*", bypass: true},
	}}
	repo := &AbstractRepository{AuthQuery: qs}
	principal := model.UserPrincipal(7)
	grants, err := repo.ActionGrants(context.Background(), principal)
	if err != nil || qs.queries != 1 {
		t.Fatalf("ActionGrants = %v after %d queries", err, qs.queries)
	}
	for _, object := range []string{"TABLE", "REPORT", "MCP", "AUDIT", "OTHER", ""} {
		for _, action := range []string{"READ", "UPDATE", "RUN", "EXPORT", "CALL", ""} {
			for _, scope := range []string{"invoice", "sales", "salary", "*", ""} {
				wantOK, wantOwn := repo.CheckActionPermission(context.Background(), principal, object, action, scope)
				gotOK, gotOwn := grants.Allows(object, action, scope)
				if gotOK != wantOK || gotOwn != wantOwn {
					t.Errorf("%s/%s/%q: set = (%v,%v), check = (%v,%v)", object, action, scope, gotOK, gotOwn, wantOK, wantOwn)
				}
			}
		}
	}
	if ok, own := grants.Allows("REPORT", "RUN", "sales"); !ok || own {
		t.Error("an exact grant must win over '*'")
	}
	if ok, _ := grants.Allows("REPORT", "EXPORT", "salary"); ok {
		t.Error("only exact and '*' low_limit values may match")
	}
	if ok, own := grants.Allows("AUDIT", "READ", "event"); !ok || own {
		t.Error("bypass_scope must suppress row scoping")
	}
}

func TestActionGrantsFailsClosed(t *testing.T) {
	ctx := context.Background()
	if _, err := (&AbstractRepository{}).ActionGrants(ctx, model.UserPrincipal(7)); err == nil {
		t.Error("an unwired repository must error")
	}
	repo := &AbstractRepository{AuthQuery: &grantRows{grants: []testGrant{{object: "TABLE", action: "READ", lowLimit: "*"}}}}
	if _, err := repo.ActionGrants(ctx, model.Principal{}); err == nil {
		t.Error("a zero principal must error")
	}
	if _, err := repo.ActionGrants(ctx, model.Principal{Kind: "agent", ID: "a"}); err == nil {
		t.Error("an unregistered kind must error")
	}
	short := &AbstractRepository{AuthQuery: &grantRows{grants: []testGrant{{object: "TABLE", action: "READ", lowLimit: "*"}}, columns: 4}}
	if _, err := short.ActionGrants(ctx, model.UserPrincipal(7)); err == nil {
		t.Error("a read query without bypass_scope must error, not panic")
	}
	failing := &AbstractRepository{AuthQuery: &grantRows{fail: true}}
	if _, err := failing.ActionGrants(ctx, model.UserPrincipal(7)); err == nil {
		t.Error("a query failure must surface")
	}
	var zero model.GrantSet
	if ok, _ := zero.Allows("TABLE", "READ", "*"); ok {
		t.Error("the zero GrantSet must allow nothing")
	}
}
