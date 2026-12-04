package user

import (
	"context"
	"errors"
	"testing"

	"github.com/nauticana/keel/common"
	"github.com/nauticana/keel/model"
)

// staffStore has users 7 and 8 in partner 11, user 9 in partner 12, user 6 in
// none, and one partner-scoped role.
func staffStore() *memStore {
	store := newMemStore(6, 7, 8, 9)
	store.members[[2]int64{7, 11}] = true
	store.members[[2]int64{8, 11}] = true
	store.members[[2]int64{9, 12}] = true
	store.scoped["PARTNER_STAFF"] = true
	return store
}

func TestGrantAndRevokePartnerRole(t *testing.T) {
	store := staffStore()
	store.logChanges = true
	svc := newLocalUserService(t, store)
	ctx := common.WithRequestID(context.Background(), "req-1")
	if err := svc.GrantPartnerRole(ctx, 11, 8, 7, "PARTNER_STAFF"); err != nil {
		t.Fatal(err)
	}
	if err := svc.GrantPartnerRole(ctx, 11, 8, 7, "PARTNER_STAFF"); err != nil {
		t.Fatalf("granting a held role: %v", err)
	}
	if !store.roles[7]["PARTNER_STAFF"] || len(store.changeLog.changes) != 1 {
		t.Fatalf("roles %v, changes %d", store.roles[7], len(store.changeLog.changes))
	}
	c := store.changeLog.changes[0]
	if c.TableName != "user_permission" || c.Action != model.ChangeInsert || c.PartnerID != 11 || c.CreatedBy != 8 ||
		c.RequestID != "req-1" || c.NewData["role_id"] != "PARTNER_STAFF" {
		t.Errorf("grant record %+v", c)
	}

	token, _ := svc.CreateRefreshToken(&model.UserSession{Id: 7, SignInMethod: SignInPassword}, SessionDevice{})
	if err := svc.RevokePartnerRole(ctx, 11, 8, 7, "PARTNER_STAFF"); err != nil {
		t.Fatal(err)
	}
	if store.roles[7]["PARTNER_STAFF"] || len(store.changeLog.changes) != 2 || store.changeLog.changes[1].Action != model.ChangeUpdate || store.changeLog.changes[1].OldData["endda"] != nil {
		t.Fatalf("after revoke: roles %v, changes %+v", store.roles[7], store.changeLog.changes)
	}
	if _, err := svc.ValidateRefreshToken(token, SessionDevice{}); !errors.Is(err, ErrInvalidRefreshToken) {
		t.Errorf("a revoke must end the member's sessions: %v", err)
	}
	if err := svc.RevokePartnerRole(ctx, 11, 8, 7, "PARTNER_STAFF"); !errors.Is(err, ErrNoRoleGrant) {
		t.Errorf("revoking a role not held: %v", err)
	}
}

func TestPartnerRoleChangesAreRefused(t *testing.T) {
	store := staffStore()
	svc := newLocalUserService(t, store)
	ctx := context.Background()
	for name, c := range map[string]struct {
		partner     int64
		actor, user int
		role        string
		want        error
	}{
		"own roles":       {11, 7, 7, "PARTNER_STAFF", ErrSelfAction},
		"another partner": {11, 8, 9, "PARTNER_STAFF", ErrNoMembership},
		"not a member":    {11, 8, 6, "PARTNER_STAFF", ErrNoMembership},
		"outside actor":   {11, 9, 7, "PARTNER_STAFF", ErrNoMembership},
		"platform role":   {11, 8, 7, "SUPER", ErrRoleNotPartnerScope},
		"no partner":      {0, 8, 7, "PARTNER_STAFF", ErrNoMembership},
	} {
		for _, change := range []func(context.Context, int64, int, int, string) error{svc.GrantPartnerRole, svc.RevokePartnerRole} {
			if err := change(ctx, c.partner, c.actor, c.user, c.role); !errors.Is(err, c.want) {
				t.Errorf("%s: %v, want %v", name, err, c.want)
			}
		}
	}
	if len(store.roles[7]) != 0 || len(store.changeLog.changes) != 0 {
		t.Errorf("refused changes wrote roles %v, records %d", store.roles, len(store.changeLog.changes))
	}
}

func TestPartnerRoleFailsWhenTheRecordFails(t *testing.T) {
	store := staffStore()
	store.logChanges = true
	store.changeLog.err = errDatabaseDown
	svc := newLocalUserService(t, store)
	if err := svc.GrantPartnerRole(context.Background(), 11, 8, 7, "PARTNER_STAFF"); !errors.Is(err, errDatabaseDown) {
		t.Fatalf("err = %v", err)
	}
	if store.commits != 0 || store.rollbacks != 1 {
		t.Errorf("commits %d rollbacks %d; a failed record must roll back the grant", store.commits, store.rollbacks)
	}
}
